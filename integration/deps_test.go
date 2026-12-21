package integration

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestServicesCannotOpenItems checks SR4 in the code: no service depends on
// the packages that open an item (crypto-envelope/kem) or read a key file
// (crypto-envelope/keyfile), so no server code has a path to sk_E.
//
// The services' binaries still contain ML-KEM-1024 decapsulation: Go's TLS
// stack links it through crypto/hpke. That code has no key file to use, so
// the check is on the packages, not on the symbols.
func TestServicesCannotOpenItems(t *testing.T) {
	forbidden := []string{
		"github.com/radix54/crypto-envelope/kem",
		"github.com/radix54/crypto-envelope/keyfile",
	}
	for _, name := range []string{"enrollment", "round", "submission", "tally"} {
		cmd := exec.Command("go", "list", "-deps", "./...") //nolint:gosec // fixed arguments
		cmd.Dir = filepath.Join(sys.root, "anon-fb-"+name)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list in %s: %v", name, err)
		}
		for dep := range strings.Lines(string(out)) {
			for _, bad := range forbidden {
				if strings.TrimSpace(dep) == bad {
					t.Errorf("%s depends on %s", name, bad)
				}
			}
		}
	}
}
