package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"opa-auth-service/internal/middleware"
	"opa-auth-service/internal/opa"
)

var testSecret = []byte("test-secret")

func setupEngine(t *testing.T) *opa.Engine {
	t.Helper()
	_, thisFile, _, _ := runtime.Caller(0)
	policyPath := filepath.Join(filepath.Dir(thisFile), "..", "..", "policies", "authz.rego")
	engine, err := opa.NewEngine(policyPath)
	if err != nil {
		t.Fatalf("init engine: %v", err)
	}
	return engine
}

func makeToken(roles []string) string {
	claims := jwt.MapClaims{
		"sub": "test-user",
		"exp": jwt.NewNumericDate(time.Now().Add(time.Hour)),
		"realm_access": map[string]interface{}{
			"roles": roles,
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	s, _ := token.SignedString(testSecret)
	return s
}

func TestAuthMiddleware(t *testing.T) {
	engine := setupEngine(t)
	handler := middleware.Auth(engine, testSecret)(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	)

	tests := []struct {
		name   string
		method string
		token  string
		status int
	}{
		{"admin GET allowed", "GET", makeToken([]string{"admin"}), http.StatusOK},
		{"admin POST allowed", "POST", makeToken([]string{"admin"}), http.StatusOK},
		{"reader GET allowed", "GET", makeToken([]string{"reader"}), http.StatusOK},
		{"reader POST denied", "POST", makeToken([]string{"reader"}), http.StatusForbidden},
		{"no roles denied", "GET", makeToken([]string{}), http.StatusForbidden},
		{"unknown role denied", "GET", makeToken([]string{"editor"}), http.StatusForbidden},
		{"no token", "GET", "", http.StatusUnauthorized},
		{"invalid token", "GET", "not-a-jwt", http.StatusUnauthorized},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "/resource", nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Errorf("got status %d, want %d", rec.Code, tc.status)
			}
		})
	}
}
