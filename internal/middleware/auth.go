package middleware

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"opa-auth-service/internal/opa"
)

func Auth(engine *opa.Engine, jwtSecret []byte) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, err := parseBearer(r, jwtSecret)
			if err != nil {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
				return
			}

			claims, ok := token.Claims.(jwt.MapClaims)
			if !ok {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid claims"})
				return
			}

			input := opa.Input{
				Method: r.Method,
				Path:   r.URL.Path,
				Roles:  extractRoles(claims),
			}

			allowed, err := engine.Eval(r.Context(), input)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "authorization error"})
				return
			}
			if !allowed {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error":  "access denied",
					"reason": fmt.Sprintf("insufficient permissions for %s %s", r.Method, r.URL.Path),
				})
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func parseBearer(r *http.Request, secret []byte) (*jwt.Token, error) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return nil, fmt.Errorf("missing or invalid Authorization header")
	}
	return jwt.Parse(strings.TrimPrefix(auth, "Bearer "), func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return secret, nil
	})
}

func extractRoles(claims jwt.MapClaims) []string {
	realmAccess, ok := claims["realm_access"].(map[string]interface{})
	if !ok {
		return []string{}
	}
	rolesRaw, ok := realmAccess["roles"].([]interface{})
	if !ok {
		return []string{}
	}
	roles := make([]string, 0, len(rolesRaw))
	for _, r := range rolesRaw {
		if s, ok := r.(string); ok {
			roles = append(roles, s)
		}
	}
	return roles
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
