package pf.components.member

import rego.v1

# The applicant's membership names an institution the owner allows.
#   membership  membership  about the applicant, institution
# -> Decision about the applicant.
interface := {
	"output": "Decision",
	"inputs": {"membership": {"type": "membership", "role": "applicant"}},
	"policy_data_schema": {
		"type": "object",
		"properties": {"allowedInstitutions": {"type": "array", "items": {"type": "string"}}},
		"required": ["allowedInstitutions"],
	},
}

members contains membership.subject if {
	some membership in input.inputs.membership
	membership.claims.institution in input.policy_data.allowedInstitutions
}

output := {"allow": count(members) > 0, "parameters": {"subject": sort(members)}}
