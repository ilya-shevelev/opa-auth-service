package authz

import rego.v1

test_admin_get if {
	allow with input as {"method": "GET", "path": "/resource", "roles": ["admin"]}
}

test_admin_post if {
	allow with input as {"method": "POST", "path": "/resource", "roles": ["admin"]}
}

test_reader_get if {
	allow with input as {"method": "GET", "path": "/resource", "roles": ["reader"]}
}

test_reader_post_denied if {
	not allow with input as {"method": "POST", "path": "/resource", "roles": ["reader"]}
}

test_no_roles_denied if {
	not allow with input as {"method": "GET", "path": "/resource", "roles": []}
}

test_unknown_role_denied if {
	not allow with input as {"method": "GET", "path": "/resource", "roles": ["editor"]}
}
