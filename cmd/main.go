// Command cmd refreshes the display metadata embedded in the aaguids package.
package main

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	convenienceURL = "https://c-mds.fidoalliance.org/"
	// Pin the snapshot before the retired community endpoint starts returning {}.
	communityURL = "https://raw.githubusercontent.com/passkeydeveloper/passkey-authenticator-aaguids/cbe87dc633b8738b0af3d024055203d585e82071/combined_aaguid.json"
	outputPath   = "aaguids.json"
)

var aaguidPattern = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

type displayMetadata struct {
	Name      string `json:"name"`
	IconDark  string `json:"icon_dark,omitempty"`
	IconLight string `json:"icon_light,omitempty"`
}

type convenienceMetadata struct {
	FriendlyNames     map[string]string `json:"friendlyNames"`
	Icon              string            `json:"icon"`
	IconDark          string            `json:"iconDark"`
	ProviderLogoLight string            `json:"providerLogoLight"`
	ProviderLogoDark  string            `json:"providerLogoDark"`
}

func main() {
	fidoFile := flag.String("fido-json", "", "read FIDO convenience metadata from a local JSON file")
	communityFile := flag.String("community-json", "", "read the community snapshot from a local JSON file")
	flag.Parse()

	if err := refresh(*fidoFile, *communityFile); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func refresh(fidoFile, communityFile string) error {
	client := &http.Client{Timeout: 30 * time.Second}

	var entries map[string]displayMetadata
	if err := readJSON(client, communityURL, communityFile, &entries); err != nil {
		return fmt.Errorf("load community snapshot: %w", err)
	}
	if len(entries) == 0 {
		return errors.New("community snapshot is empty")
	}
	for id, entry := range entries {
		if !aaguidPattern.MatchString(id) || strings.TrimSpace(entry.Name) == "" {
			return fmt.Errorf("invalid community entry for %q", id)
		}
	}

	var convenience map[string]json.RawMessage
	if err := readJSON(client, convenienceURL, fidoFile, &convenience); err != nil {
		return fmt.Errorf("load FIDO convenience metadata: %w", err)
	}
	var serial int
	if err := json.Unmarshal(convenience["no"], &serial); err != nil || serial < 1 || len(convenience) < 2 {
		return errors.New("invalid FIDO convenience metadata snapshot")
	}
	delete(convenience, "no")
	for id, value := range convenience {
		if !aaguidPattern.MatchString(id) {
			return fmt.Errorf("invalid FIDO AAGUID %q", id)
		}
		var entry convenienceMetadata
		if err := json.Unmarshal(value, &entry); err != nil {
			return fmt.Errorf("decode FIDO entry %s: %w", id, err)
		}

		name := entry.FriendlyNames["en-US"]
		if strings.TrimSpace(name) == "" {
			for _, locale := range slices.Sorted(maps.Keys(entry.FriendlyNames)) {
				if translation := entry.FriendlyNames[locale]; strings.TrimSpace(translation) != "" {
					name = translation
					break
				}
			}
		}

		fallback := entries[id]
		name = cmp.Or(strings.TrimSpace(name), fallback.Name)
		if name == "" {
			continue
		}
		entries[id] = displayMetadata{
			Name:      name,
			IconDark:  cmp.Or(entry.ProviderLogoDark, entry.IconDark, entry.Icon, fallback.IconDark),
			IconLight: cmp.Or(entry.ProviderLogoLight, entry.Icon, fallback.IconLight),
		}
	}
	for id, entry := range entries {
		entry.IconDark = normalizeIcon(entry.IconDark)
		entry.IconLight = normalizeIcon(entry.IconLight)
		entries[id] = entry
	}

	if err := writeRegistry(entries); err != nil {
		return fmt.Errorf("write %s: %w", outputPath, err)
	}
	fmt.Printf("Wrote %d AAGUIDs from FIDO convenience metadata #%d and the community snapshot\n", len(entries), serial)
	return nil
}

func normalizeIcon(icon string) string {
	header, payload, _ := strings.Cut(icon, ",")
	switch header {
	case "data:image/svg+xml;base64", "data:image/png;base64", "data:image/jpeg;base64":
	default:
		return ""
	}
	payload += strings.Repeat("=", (4-len(payload)%4)%4)
	decoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || len(decoded) == 0 {
		return ""
	}
	if header != "data:image/svg+xml;base64" {
		// Some upstream raster icons are labeled PNG but contain JPEG data.
		switch contentType := http.DetectContentType(decoded); contentType {
		case "image/png", "image/jpeg":
			header = "data:" + contentType + ";base64"
		default:
			return ""
		}
	}
	return header + "," + payload
}

func readJSON(client *http.Client, url, path string, data any) error {
	if path != "" {
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return json.Unmarshal(content, data)
	}

	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(data)
}

func writeRegistry(entries map[string]displayMetadata) error {
	file, err := os.CreateTemp(".", ".aaguids-*.json")
	if err != nil {
		return err
	}
	defer func() {
		// After a successful rename the temporary pathname no longer exists.
		_ = os.Remove(file.Name())
	}()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	encodeErr := encoder.Encode(entries)
	closeErr := file.Close()
	if err := errors.Join(encodeErr, closeErr); err != nil {
		return err
	}
	if err := os.Chmod(file.Name(), 0644); err != nil {
		return err
	}
	return os.Rename(file.Name(), outputPath)
}
