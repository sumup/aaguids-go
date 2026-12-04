package aaguids

import (
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
	"sync"
)

//go:generate go run ./cmd

//go:embed aaguids.json
var registryJSON []byte

var registry = sync.OnceValue(func() map[string]Metadata {
	var entries map[string]Metadata
	if err := json.Unmarshal(registryJSON, &entries); err != nil {
		panic(err)
	}
	return entries
})

// ErrNotFound indicates that an AAGUID has no display metadata.
var ErrNotFound = errors.New("not found")

// GetMetadata returns the display metadata for an AAGUID.
func GetMetadata(aaguid string) (*Metadata, error) {
	metadata, ok := registry()[strings.ToLower(aaguid)]
	if !ok {
		return nil, ErrNotFound
	}
	return &metadata, nil
}
