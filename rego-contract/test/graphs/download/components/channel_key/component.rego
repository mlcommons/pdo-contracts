package pf.components.channel_key

import rego.v1

# The applicant holds the channel key the request names.
#   key  public_key  about the applicant, key
# -> Decision about the applicant, admitting that channel_key.
interface := {
	"output": "Decision",
	"inputs": {"key": {"type": "public_key", "role": "applicant"}},
	"policy_data_schema": {},
}

default output := {"allow": false, "parameters": {}}

output := {"allow": count(holders) > 0, "parameters": {"subject": sort(holders), "channel_key": [key]}} if {
	key := input.request.channel_key
	holders := {c.subject | some c in input.inputs.key; c.claims.key == key}
}
