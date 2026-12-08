package s3api

import (
	"context"
	"encoding/xml"
	"errors"
	"log/slog"
	"net/http"

	"github.com/xMlex/s3vault/internal/domain"
	"github.com/xMlex/s3vault/internal/port"
	"github.com/xMlex/s3vault/internal/s3api/s3err"
)

// DeleteObjects (POST /bucket?delete) is the bulk form of DeleteObject.
//
// It is not an optimisation: every client that trims a repository batches keys
// (WAL-G's retention sends up to 1000 per request, `mc rm --recursive` does the
// same), and a facade that answers 405 here makes retention impossible — single
// DELETE keeps working while the repository grows without bound. The routing
// branch in classifyPost is the other half of that fix.
//
// Two limits come from the S3 contract: at most 1000 keys per request, and a
// per-key result rather than a whole-request failure. Authorization is the
// exception — every key is checked before anything is removed, so a request can
// never delete part of its list and then fail the rest.
const (
	maxDeleteObjectsKeys = 1000
	// maxDeleteObjectsBody bounds the XML document. A contract-valid request is
	// 1000 keys of the S3 maximum key length (1024 bytes), and XML escaping
	// expands a byte to five or six (`&` → `&amp;`, `\t` → `&#x9;`), so the
	// worst realistic case is a little over 5 MiB. A lower cap rejected valid
	// requests with 413 (reproduced with 1000 × 1024 `&` against 2 MiB).
	maxDeleteObjectsBody = 5 << 20
)

type deleteObjectEntry struct {
	Key string `xml:"Key"`
}

type deleteObjectsRequest struct {
	XMLName xml.Name            `xml:"Delete"`
	Quiet   bool                `xml:"Quiet"`
	Objects []deleteObjectEntry `xml:"Object"`
}

type deletedObjectXML struct {
	Key string `xml:"Key"`
}

type deleteObjectErrorXML struct {
	Key     string `xml:"Key"`
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

type deleteObjectsResultXML struct {
	XMLName xml.Name               `xml:"DeleteResult"`
	XMLNS   string                 `xml:"xmlns,attr"`
	Deleted []deletedObjectXML     `xml:"Deleted,omitempty"`
	Errors  []deleteObjectErrorXML `xml:"Error,omitempty"`
}

func (a *API) handleDeleteObjects(w http.ResponseWriter, r *http.Request, sc *scope, bucket string) {
	const op = "delete_objects"

	req, code := readDeleteObjects(w, r)
	if code != "" {
		a.metric(op, "error")
		s3err.WriteError(w, r, code, "")

		return
	}

	backendKeys, err := a.authorizeDeleteObjects(r.Context(), sc, bucket, req.Objects)
	if err != nil {
		// The virtual bucket and the key space are the policy boundary: a denied
		// key fails the whole request and nothing is removed. A key that does not
		// map to the backend key space is a bad request, not a server fault.
		if errors.Is(err, port.ErrAccessDenied) {
			a.metric(op, "denied")
			a.log.WarnContext(r.Context(), "s3 access denied",
				slog.String("op", "s3."+op),
				slog.String("access_key_id", sc.principal.AccessKeyID),
				slog.String("bucket", bucket),
			)
			s3err.WriteError(w, r, s3err.AccessDenied, "")

			return
		}

		a.metric(op, "error")
		s3err.WriteError(w, r, s3err.InvalidBucketName, "invalid object key")

		return
	}

	store, err := sc.storeFor(r.Context())
	if err != nil {
		a.metric(op, "error")
		a.log.ErrorContext(r.Context(), "s3 delete objects target",
			slog.String("op", "s3."+op),
			slog.String("err", err.Error()),
		)
		s3err.WriteError(w, r, s3err.InternalError, "")

		return
	}

	out := a.deleteObjects(r.Context(), sc, store, req, backendKeys)
	a.writeXMLResult(w, r, op, deleteObjectsResult(out, len(req.Objects)), out)
}

// readDeleteObjects decodes and validates the request document. A non-empty code
// is the S3 error to answer with, and then the decoded request must be ignored.
func readDeleteObjects(w http.ResponseWriter, r *http.Request) (deleteObjectsRequest, s3err.Code) {
	var req deleteObjectsRequest

	dec := xml.NewDecoder(http.MaxBytesReader(w, r.Body, maxDeleteObjectsBody))
	if err := dec.Decode(&req); err != nil {
		if bodyTooLarge(err) {
			return req, s3err.EntityTooLarge
		}

		return req, s3err.MalformedXML
	}

	// An empty list is not "delete nothing": S3 rejects it as a malformed
	// document, and so does this facade. Over the limit is rejected for the same
	// reason — the client has to split the request, not silently lose keys. An
	// empty key has no object behind it and would map to the prefix itself.
	if len(req.Objects) == 0 || len(req.Objects) > maxDeleteObjectsKeys {
		return req, s3err.MalformedXML
	}

	for _, obj := range req.Objects {
		if obj.Key == "" {
			return req, s3err.MalformedXML
		}
	}

	return req, ""
}

// authorizeDeleteObjects checks every key against the policy and maps it into the
// backend key space. Nothing is deleted unless the whole list passes, so a mixed
// policy cannot half-apply a request.
func (a *API) authorizeDeleteObjects(
	ctx context.Context,
	sc *scope,
	bucket string,
	objects []deleteObjectEntry,
) ([]string, error) {
	backendKeys := make([]string, len(objects))

	for i, obj := range objects {
		if err := a.auth.Allow(ctx, sc.principal, port.S3OpDelete, bucket, obj.Key); err != nil {
			return nil, err
		}

		backendKey, err := sc.backendKey(bucket, obj.Key)
		if err != nil {
			return nil, err
		}

		backendKeys[i] = backendKey
	}

	return backendKeys, nil
}

// deleteObjects removes the keys and builds the response. Storage failures are
// reported per key, as S3 does: some keys of a batch may already be gone, and a
// whole-request error would hide which ones remain.
func (a *API) deleteObjects(
	ctx context.Context,
	sc *scope,
	store port.ObjectStore,
	req deleteObjectsRequest,
	backendKeys []string,
) deleteObjectsResultXML {
	out := deleteObjectsResultXML{XMLNS: s3XMLNS}

	for i, obj := range req.Objects {
		if err := store.Delete(ctx, backendKeys[i]); err != nil {
			a.log.WarnContext(ctx, "s3 delete objects",
				slog.String("op", "s3.delete_objects"),
				slog.String("key", obj.Key),
				slog.String("err", err.Error()),
			)

			code := s3err.InternalError
			if errors.Is(err, domain.ErrInvalidPath) {
				code = s3err.NoSuchKey
			}

			out.Errors = append(out.Errors, deleteObjectErrorXML{
				Key:     obj.Key,
				Code:    string(code),
				Message: s3err.Message(code),
			})

			continue
		}

		sc.invalidateCache(ctx, backendKeys[i], "s3.delete_objects")

		// Quiet suppresses the Deleted list only; errors are still reported.
		// S3 clients rely on this to keep a 1000-key response small.
		if !req.Quiet {
			out.Deleted = append(out.Deleted, deletedObjectXML(obj))
		}
	}

	return out
}

// deleteObjectsResult is the metric label for a bulk delete. A per-key failure
// must not be reported as a plain "ok": a retention pass that deleted nothing is
// exactly the failure an operator needs to see in the metric, not only in the
// response body the client consumed.
func deleteObjectsResult(out deleteObjectsResultXML, total int) string {
	switch failed := len(out.Errors); failed {
	case 0:
		return "ok"
	case total:
		return "error"
	default:
		return "partial"
	}
}
