package pf.components.keys

import rego.v1

# Every key the applicant presents, whatever the request names: for the capability's own
# check that the request names a key the decision admits.
#   key  public_key  about the applicant, key
# -> Decision about the applicant, admitting those channel_keys.
interface := {
	"output": "Decision",
	"inputs": {"key": {"type": "public_key", "role": "applicant"}},
	"policy_data_schema": {},
}

holders contains c.subject if some c in input.inputs.key

keys contains c.claims.key if some c in input.inputs.key

output := {"allow": count(holders) > 0, "parameters": {"subject": sort(holders), "channel_key": sort(keys)}}
