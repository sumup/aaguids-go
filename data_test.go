package aaguids_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/sumup/aaguids-go"
)

func ExampleGetMetadata() {
	metadata, err := aaguids.GetMetadata("fbfc3007-154e-4ecc-8c0b-6e020557d7bd")
	if err != nil {
		panic(err)
	}

	fmt.Println(metadata.Name)
	// Output: Apple Passwords
}

func TestGetMetadata(t *testing.T) {
	t.Parallel()

	t.Run("hardware key", func(t *testing.T) {
		t.Parallel()

		metadata, err := aaguids.GetMetadata("D7781E5D-E353-46AA-AFE2-3CA49F13332A")
		if err != nil {
			t.Fatal(err)
		}
		if metadata.Name != "YubiKey 5 Series with NFC" || metadata.IconLight == "" {
			t.Errorf("unexpected YubiKey display metadata: name %q, icon present %t", metadata.Name, metadata.IconLight != "")
		}
	})

	t.Run("unknown AAGUID", func(t *testing.T) {
		t.Parallel()

		metadata, err := aaguids.GetMetadata("00000000-0000-0000-0000-000000000000")
		if metadata != nil || !errors.Is(err, aaguids.ErrNotFound) {
			t.Errorf("GetMetadata returned (%v, %v), want (nil, ErrNotFound)", metadata, err)
		}
	})
}
