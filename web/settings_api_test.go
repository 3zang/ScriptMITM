package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/scriptmitm/scriptmitm/internal/flow"
)

func TestHandleSettingsGetAndPut(t *testing.T) {
	store := defaultSettingsStore(t.TempDir())
	s := &Server{settings: store, hub: flow.NewHub()}

	getReq := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	getRec := httptest.NewRecorder()
	s.handleSettings(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want %d", getRec.Code, http.StatusOK)
	}
	var initial Settings
	if err := json.Unmarshal(getRec.Body.Bytes(), &initial); err != nil {
		t.Fatalf("decode GET response: %v", err)
	}
	if !initial.InferDomain {
		t.Fatal("default inferDomain should be true")
	}

	putReq := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"inferDomain":false}`))
	putRec := httptest.NewRecorder()
	s.handleSettings(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT status = %d, want %d", putRec.Code, http.StatusOK)
	}
	var updated Settings
	if err := json.Unmarshal(putRec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode PUT response: %v", err)
	}
	if updated.InferDomain {
		t.Fatal("PUT response inferDomain = true, want false")
	}
	if store.Get().InferDomain {
		t.Fatal("settings store was not updated")
	}
}

func TestHandleSettingsRejectsMissingInferDomain(t *testing.T) {
	s := &Server{settings: defaultSettingsStore(t.TempDir()), hub: flow.NewHub()}
	req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	s.handleSettings(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}
