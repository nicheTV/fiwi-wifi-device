package main

import "testing"

func TestEffectiveConnectionMethodBackwardCompatibility(t *testing.T) {
	tests := []struct {
		name string
		profile ServerProfile
		want string
	}{
		{name: "legacy plain profile", profile: ServerProfile{}, want: "http_upgrade"},
		{name: "legacy TLS profile", profile: ServerProfile{UseTLS: true}, want: "tls_http_upgrade"},
		{name: "explicit TLS upgrade", profile: ServerProfile{ConnectionMethod: "tls_http_upgrade"}, want: "tls_http_upgrade"},
		{name: "explicit method wins", profile: ServerProfile{ConnectionMethod: "tls_direct", UseTLS: false}, want: "tls_direct"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := effectiveConnectionMethod(tt.profile); got != tt.want {
				t.Fatalf("effectiveConnectionMethod() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSupportedConnectionMethods(t *testing.T) {
	for _, method := range []string{"http_upgrade", "tls_http_upgrade", "tls_direct"} {
		if !isSupportedConnectionMethod(method) {
			t.Errorf("expected %q to be supported", method)
		}
	}
	for _, method := range []string{"", "http_connect", "unknown"} {
		if isSupportedConnectionMethod(method) {
			t.Errorf("expected %q to be rejected", method)
		}
	}
}
