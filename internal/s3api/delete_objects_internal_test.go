package s3api

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A per-key failure must not be labelled "ok": the retention pass that deletes
// nothing is the case an operator has to see in the metric.
func TestDeleteObjectsResult(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		failed int
		total  int
		want   string
	}{
		{name: "all deleted", failed: 0, total: 2, want: "ok"},
		{name: "some failed", failed: 1, total: 2, want: "partial"},
		{name: "all failed", failed: 2, total: 2, want: "error"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out := deleteObjectsResultXML{}
			for range tc.failed {
				out.Errors = append(out.Errors, deleteObjectErrorXML{})
			}

			assert.Equal(t, tc.want, deleteObjectsResult(out, tc.total))
		})
	}
}
