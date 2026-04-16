package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuildRouterExposesSAMLMetadata(t *testing.T) {
	t.Parallel()

	router, err := buildRouter()
	if err != nil {
		t.Fatalf("buildRouter() error = %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/saml/metadata", nil)

	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "EntityDescriptor") {
		t.Fatalf("metadata response does not contain EntityDescriptor: %s", rr.Body.String())
	}
}
