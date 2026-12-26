package proxy

import (
	"net/http"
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
