package main

import (
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func main() {
	roles := flag.String("roles", "reader", "comma-separated roles")
	secret := flag.String("secret", "super-secret-key", "JWT signing secret")
	sub := flag.String("sub", "test-user", "subject claim")
	flag.Parse()

	claims := jwt.MapClaims{
		"sub": *sub,
		"iss": "test-issuer",
		"exp": jwt.NewNumericDate(time.Now().Add(time.Hour)),
		"realm_access": map[string]interface{}{
			"roles": strings.Split(*roles, ","),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	s, err := token.SignedString([]byte(*secret))
	if err != nil {
		fmt.Printf("error: %v\n", err)
		return
	}
	fmt.Println(s)
}
