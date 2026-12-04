<div align="center">

# AAGUIDs

[![Go Reference](https://pkg.go.dev/badge/github.com/sumup/aaguids-go.svg)](https://pkg.go.dev/github.com/sumup/aaguids-go)
[![CI Status](https://github.com/sumup/aaguids-go/actions/workflows/ci.yml/badge.svg)](https://github.com/sumup/aaguids-go/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/sumup/aaguids-go)](./LICENSE)

</div>

Show users which passkey provider or FIDO2 security key they registered.
Given an AAGUID from a WebAuthn registration, the library returns a display name
and, when available, icons for light and dark backgrounds.

The library ships with a snapshot of FIDO and community display data. Lookups
work offline.

## Usage

Requires Go 1.25 or later.

```sh
go get github.com/sumup/aaguids-go
```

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

Lookups are case-insensitive. If `GetMetadata` returns `ErrNotFound`, use a
generic label such as “Passkey”. This also covers an all-zero AAGUID.
`IconLight` and `IconDark` are data URIs when available and empty strings
otherwise.

Use the display data in passkey management screens. For attestation or
authenticator policy, use the [signed FIDO Metadata Service feed](https://fidoalliance.org/metadata/).

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) to refresh the registry and run the checks.
