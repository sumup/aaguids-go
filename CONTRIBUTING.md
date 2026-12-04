# Contributing

## Refresh the registry

From the repository root, run these commands with Go 1.25 or later.

```sh
go generate ./...
go test ./...
```

Review and commit the regenerated `aaguids.json`.

The generator uses the [FIDO Convenience Metadata Service](https://c-mds.fidoalliance.org/)
for display names and icons. A pinned snapshot of the
[community AAGUID list](https://github.com/passkeydeveloper/passkey-authenticator-aaguids)
fills gaps in the FIDO feed. The generator points to a commit from before the
community endpoints' scheduled retirement on January 6, 2027, so it can still
fetch the snapshot as long as that commit remains available on GitHub.

If either endpoint is unavailable, you can regenerate from saved downloads
instead. The URLs are defined in [cmd/main.go](./cmd/main.go).

```sh
go run ./cmd -fido-json convenience-metadata.json -community-json combined_aaguid.json
go test ./...
```

## Run the checks

Run `make test` for the race-enabled test suite and `make lint` if you have
`golangci-lint` installed.
