package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"

	"opa-auth-service/internal/middleware"
	"opa-auth-service/internal/opa"
)

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	policyPath := flag.String("policy", "policies/authz.rego", "path to rego policy")
	jwtSecret := flag.String("jwt-secret", "super-secret-key", "JWT signing secret (HS256)")
	flag.Parse()

	engine, err := opa.NewEngine(*policyPath)
	if err != nil {
		log.Fatalf("init opa engine: %v", err)
	}

	go opa.WatchPolicy(engine, *policyPath)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /resource", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"message": "secret resource content",
		})
	})

	handler := middleware.Auth(engine, []byte(*jwtSecret))(mux)

	log.Printf("server listening on %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, handler))
}
