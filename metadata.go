package aaguids

// Metadata contains display information about an authenticator.
type Metadata struct {
	// Name is the name of the authenticator.
	Name string `json:"name" yaml:"name" mapstructure:"name"`
	// IconDark is an optional base64-encoded image data URI for dark backgrounds.
	IconDark string `json:"icon_dark,omitempty" yaml:"icon_dark,omitempty" mapstructure:"icon_dark,omitempty"`
	// IconLight is an optional base64-encoded image data URI for light backgrounds.
	IconLight string `json:"icon_light,omitempty" yaml:"icon_light,omitempty" mapstructure:"icon_light,omitempty"`
}
