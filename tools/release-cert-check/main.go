// Command release-cert-check refuses an atlasent-verify release certificate
// whose Fulcio extensions do not name this repository by its immutable
// GitHub IDs. Run it after cosign verify-blob has verified the signature with
// the same certificate; it is not a replacement for that step.
//
//	go run ./tools/release-cert-check <artifact>.pem [...]
//
// Exit status: 0 every certificate passed, 1 one was refused, 2 usage error.
package main

import (
	"fmt"
	"os"

	"github.com/AtlaSent/atlasent-verify/internal/releasecert"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: release-cert-check <certificate.pem> [...]")
		os.Exit(2)
	}
	failed := false
	for _, path := range os.Args[1:] {
		raw, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
			os.Exit(2)
		}
		cert, err := releasecert.Parse(raw)
		if err == nil {
			err = releasecert.Check(cert)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "REFUSED %s: %v\n", path, err)
			failed = true
			continue
		}
		fmt.Printf("OK %s: repository %s, owner %s\n", path, releasecert.RepositoryID, releasecert.OwnerID)
	}
	if failed {
		os.Exit(1)
	}
}
