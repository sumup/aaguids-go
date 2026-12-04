# AAGUIDs

Look up display names and optional light and dark icons for passkey providers
and FIDO2 security keys by AAGUID (Authenticator Attestation Global Unique
Identifier). Lookups are case-insensitive, work offline, and return
`ErrNotFound` when display metadata is unavailable.

```go
package main

import (
	"fmt"
	"log"

	"github.com/sumup/aaguids-go"
)

func main() {
	metadata, err := aaguids.GetMetadata("fbfc3007-154e-4ecc-8c0b-6e020557d7bd")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(metadata.Name) // Apple Passwords
}
```

Use these names and icons in passkey management screens. Keep a generic label
for unknown or zeroed AAGUIDs. For attestation or authenticator policy, use the
current signed [FIDO Metadata Service (MDS) BLOB](https://fidoalliance.org/metadata/).
The legacy `RawMetadata` value exposes a historical decoded snapshot.

## Refreshing the registry

Run `go generate ./...` from the repository root with Go 1.25 or newer, then
run `go test ./...`. Commit the regenerated `aaguids.json` with the source
changes.

The generator uses published display metadata from the
[FIDO Convenience Metadata Service](https://c-mds.fidoalliance.org/). A pinned
snapshot of the [community AAGUID list](https://github.com/passkeydeveloper/passkey-authenticator-aaguids)
supplies fallback names and icons, including for authenticator models that have
yet to migrate to FIDO. The pin keeps refreshes working after the community
endpoints start returning empty results on January 6, 2027.

To regenerate from saved downloads, run
`go run ./cmd -fido-json convenience-metadata.json -community-json combined_aaguid.json`.

The registry covers published, named AAGUIDs from those sources. Providers can
omit or zero the AAGUID, and published registries can have gaps.
