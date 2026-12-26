package proxy

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsStreamingResponse(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		want        bool
	}{
		{name: "event stream", contentType: "text/event-stream; charset=utf-8", want: true},
		{name: "ndjson", contentType: "application/x-ndjson", want: true},
		{name: "flv", contentType: "video/x-flv", want: true},
		{name: "flv mixed case", contentType: " VIDEO/X-FLV ", want: true},
		{name: "mp4", contentType: "video/mp4", want: true},
		{name: "audio", contentType: "audio/aac", want: true},
		{name: "hls", contentType: "application/vnd.apple.mpegurl", want: true},
		{name: "dash", contentType: "application/dash+xml", want: true},
		{name: "ogg", contentType: "application/ogg", want: true},
		{name: "json", contentType: "application/json", want: false},
		{name: "html", contentType: "text/html; charset=utf-8", want: false},
		{name: "empty", contentType: "", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := make(http.Header)
			if tt.contentType != "" {
				headers.Set("Content-Type", tt.contentType)
			}
			if got := isStreamingResponse(headers); got != tt.want {
				t.Fatalf("isStreamingResponse(%q) = %v, want %v", tt.contentType, got, tt.want)
			}
		})
	}
}

func TestHandleRejectsClientOutsideInterceptClients(t *testing.T) {
	_, network, err := net.ParseCIDR("192.168.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{clients: []*net.IPNet{network}}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = "198.51.100.10:12345"
	rec := httptest.NewRecorder()
	p.handle(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}
