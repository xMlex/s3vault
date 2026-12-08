package s3api_test

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// DeleteObjects is the bulk form of DELETE and the only bucket-level POST. The
// facade answered 405 to it, so a client that trims a repository (WAL-G
// retention, `mc rm --recursive`) could not delete anything while single
// DELETE worked — the whole reason this handler exists.
func TestSDKDeleteObjects(t *testing.T) {
	t.Parallel()

	api, store, cleanup := newTestAPIStore(t, "vault", false)
	t.Cleanup(cleanup)

	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)

	client := s3.New(s3.Options{
		BaseEndpoint: aws.String(srv.URL),
		Region:       mpRegion,
		Credentials:  credentials.NewStaticCredentialsProvider("AKIATEST", "secretsecretsecretsecret", ""),
		UsePathStyle: true,
	})

	ctx := context.Background()
	for _, key := range []string{"wal/1", "wal/2", "wal/3"} {
		_, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String("vault"),
			Key:    aws.String(key),
			Body:   bytes.NewReader([]byte("payload " + key)),
		})
		require.NoError(t, err)
	}

	out, err := client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String("vault"),
		Delete: &types.Delete{
			Objects: []types.ObjectIdentifier{
				{Key: aws.String("wal/1")},
				{Key: aws.String("wal/2")},
			},
		},
	})
	require.NoError(t, err)
	require.Len(t, out.Deleted, 2)
	assert.Empty(t, out.Errors)

	_, err = client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String("vault"),
		Key:    aws.String("wal/1"),
	})
	require.Error(t, err, "key 1 must be gone")

	_, err = client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String("vault"),
		Key:    aws.String("wal/3"),
	})
	require.NoError(t, err, "key 3 was not in the request and must survive")

	// The gateway stores under the keying prefix; a delete that only reported
	// success without touching the store would leave the object behind.
	assert.Len(t, store.body, 1)
}

// Deleting a key that does not exist is success, as in S3: retention passes keep
// re-sending keys after a previous pass removed them, and a non-idempotent
// answer would turn that into a failing backup.
func TestSDKDeleteObjectsMissingKey(t *testing.T) {
	t.Parallel()

	api, _, cleanup := newTestAPIStore(t, "vault", false)
	t.Cleanup(cleanup)

	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)

	client := s3.New(s3.Options{
		BaseEndpoint: aws.String(srv.URL),
		Region:       mpRegion,
		Credentials:  credentials.NewStaticCredentialsProvider("AKIATEST", "secretsecretsecretsecret", ""),
		UsePathStyle: true,
	})

	out, err := client.DeleteObjects(context.Background(), &s3.DeleteObjectsInput{
		Bucket: aws.String("vault"),
		Delete: &types.Delete{
			Objects: []types.ObjectIdentifier{{Key: aws.String("never/existed")}},
		},
	})
	require.NoError(t, err)
	require.Len(t, out.Deleted, 1)
	assert.Empty(t, out.Errors)
}

// Quiet suppresses the Deleted list (S3 clients use it to keep a 1000-key
// response small) and must not turn the call into a no-op.
func TestSDKDeleteObjectsQuiet(t *testing.T) {
	t.Parallel()

	api, store, cleanup := newTestAPIStore(t, "vault", false)
	t.Cleanup(cleanup)

	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)

	client := s3.New(s3.Options{
		BaseEndpoint: aws.String(srv.URL),
		Region:       mpRegion,
		Credentials:  credentials.NewStaticCredentialsProvider("AKIATEST", "secretsecretsecretsecret", ""),
		UsePathStyle: true,
	})

	ctx := context.Background()
	_, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("vault"),
		Key:    aws.String("quiet/1"),
		Body:   bytes.NewReader([]byte("payload")),
	})
	require.NoError(t, err)

	out, err := client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String("vault"),
		Delete: &types.Delete{
			Quiet:   aws.Bool(true),
			Objects: []types.ObjectIdentifier{{Key: aws.String("quiet/1")}},
		},
	})
	require.NoError(t, err)
	assert.Empty(t, out.Deleted)
	assert.Empty(t, out.Errors)
	assert.Empty(t, store.body)
}

// The virtual bucket is the authorization boundary: a bulk delete must be
// refused for a bucket the principal may not touch, before any key is removed.
func TestSDKDeleteObjectsWrongBucket(t *testing.T) {
	t.Parallel()

	api, store, cleanup := newTestAPIStore(t, "vault", false)
	t.Cleanup(cleanup)

	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)

	client := s3.New(s3.Options{
		BaseEndpoint: aws.String(srv.URL),
		Region:       mpRegion,
		Credentials:  credentials.NewStaticCredentialsProvider("AKIATEST", "secretsecretsecretsecret", ""),
		UsePathStyle: true,
	})

	ctx := context.Background()
	_, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("vault"),
		Key:    aws.String("doc.txt"),
		Body:   bytes.NewReader([]byte("payload")),
	})
	require.NoError(t, err)

	_, err = client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String("other"),
		Delete: &types.Delete{
			Objects: []types.ObjectIdentifier{{Key: aws.String("doc.txt")}},
		},
	})
	require.Error(t, err)
	assert.Len(t, store.body, 1, "a denied bulk delete must not remove anything")
}

// The S3 contract caps one request at 1000 keys. Over the cap the answer is
// MalformedXML (400), never a partial delete: the client has to split the list.
func TestSDKDeleteObjectsOverLimit(t *testing.T) {
	t.Parallel()

	api, _, cleanup := newTestAPIStore(t, "vault", false)
	t.Cleanup(cleanup)

	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)

	client := s3.New(s3.Options{
		BaseEndpoint: aws.String(srv.URL),
		Region:       mpRegion,
		Credentials:  credentials.NewStaticCredentialsProvider("AKIATEST", "secretsecretsecretsecret", ""),
		UsePathStyle: true,
	})

	objects := make([]types.ObjectIdentifier, 0, 1001)
	for i := range 1001 {
		objects = append(objects, types.ObjectIdentifier{Key: aws.String("bulk/" + strconv.Itoa(i))})
	}

	_, err := client.DeleteObjects(context.Background(), &s3.DeleteObjectsInput{
		Bucket: aws.String("vault"),
		Delete: &types.Delete{Objects: objects},
	})
	require.Error(t, err)
}
