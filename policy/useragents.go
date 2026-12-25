package policy

// UserAgentPreset pairs a label with a User-Agent string for the dashboard
// picker.
type UserAgentPreset struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// UserAgentPresets returns the fixed catalogue of real browser User-Agent
// strings the original Groxy rotated at random. Values are kept verbatim so
// traffic experiments can be reproduced; a fresh slice is built on every call
// so callers cannot mutate a shared table.
func UserAgentPresets() []UserAgentPreset {
	return []UserAgentPreset{
		{Label: "Chrome 91 · Windows 10", Value: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"},
		{Label: "Safari 14.1 · macOS 11", Value: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.1 Safari/605.1.15"},
		{Label: "Firefox 89 · Windows 10", Value: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:89.0) Gecko/20100101 Firefox/89.0"},
		{Label: "Chrome 123 · Windows 10", Value: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36"},
		{Label: "Firefox 124 · Windows 10", Value: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0"},
		{Label: "Edge 123 · Windows 10", Value: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36 Edg/123.0.2420.81"},
		{Label: "Opera 109 · Windows 10", Value: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36 OPR/109.0.0.0"},
		{Label: "Chrome 123 · macOS 14", Value: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36"},
		{Label: "Firefox 124 · macOS 14", Value: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.4; rv:124.0) Gecko/20100101 Firefox/124.0"},
		{Label: "Safari 17.4 · macOS 14", Value: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15"},
		{Label: "Opera 109 · macOS 14", Value: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36 OPR/109.0.0.0"},
		{Label: "Chrome 123 · Linux", Value: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36"},
		{Label: "Firefox 124 · Linux", Value: "Mozilla/5.0 (X11; Linux i686; rv:124.0) Gecko/20100101 Firefox/124.0"},
	}
}
