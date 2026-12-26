package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStaticHandlerServesJDLoonTemplate(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/templates/jd-loon.js", nil)
	rec := httptest.NewRecorder()
	(&Server{}).staticHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if !strings.Contains(rec.Body.String(), "function onRequest(ctx)") {
		t.Fatal("JD Loon template body was not embedded in the web bundle")
	}
}
