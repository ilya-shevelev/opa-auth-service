package authz

import rego.v1

default allow := false

allow if {
	input.method == "GET"
	some role in input.roles
	role == "reader"
}

allow if {
	some role in input.roles
	role == "admin"
}
