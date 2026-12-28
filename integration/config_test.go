package integration

import (
	"context"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestServicesRefuseWeakSettings starts the real round-service, submission-
// service and tally-worker binaries with one setting below the security
// standard each, and checks that each stops at once with a message naming
// the setting. The configuration is checked before the database is opened.
func TestServicesRefuseWeakSettings(t *testing.T) {
	for _, tc := range []struct {
		service, key, value string
	}{
		{"round", "R_MIN", "9"},
		{"round", "T", "2"},
		{"round", "MIN_ROUND_SPAN", "1h"},
		{"round", "MIN_ROUND_SPAN", "2161h"}, // over 90 days, the longest round
		{"round", "R_MAX", "5001"},
		{"round", "R_MAX", "1383"}, // does not fit SUBMIT_MAX_BYTES=64000
		{"submission", "SUBMIT_MAX_BYTES", "5442"},
		{"tally", "RETENTION_DAYS", "91"},
	} {
		t.Run(tc.service+" "+tc.key+"="+tc.value, func(t *testing.T) {
			svc := sys.services[tc.service]
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, svc.bin) //nolint:gosec // the binary the harness just built
			cmd.Env = append(slices.DeleteFunc(slices.Clone(svc.env), func(kv string) bool {
				return strings.HasPrefix(kv, tc.key+"=")
			}), tc.key+"="+tc.value)
			out, err := cmd.CombinedOutput()
			if err == nil || ctx.Err() != nil {
				t.Fatalf("the service did not stop at once: err %v\n%s", err, out)
			}
			if !strings.Contains(string(out), tc.key) {
				t.Errorf("the message does not name %s:\n%s", tc.key, out)
			}
		})
	}
}
