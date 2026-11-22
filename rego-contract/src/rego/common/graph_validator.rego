# REGO_GRAPH_VALIDATOR: the trusted check set_rego_policy runs over a policy graph and the
# interfaces of its components before anything is stored. The contract embeds this source.
#   input : { "graph": <policy graph>, "interfaces": { <component id>: <interface> } }
#   output (data.validate.result): every problem, sorted; an empty list means the graph is valid
#
# Comprehensions stay in rule bodies or behind functions, and none is nested in another:
# regorus refuses both forms.

package validate

import rego.v1

policy := input.graph

nodes := policy.nodes

capability := policy.capability

# the capability's parameters, read only when they have their shape: regorus fails a builtin
# or an iteration given a value of the wrong kind
parameters := capability.parameters if is_array(capability.parameters)

interfaces := input.interfaces

presented := {"from": "presented"}

text(s) if {
	is_string(s)
	s != ""
}

# ids, input names, roles and types become keys and package names
identifier(s) if {
	is_string(s)
	regex.match(`^[A-Za-z0-9_]+$`, s)
}

problems contains sprintf("%v is not a name: letters, digits and _ only", [s]) if {
	some s in names
	not identifier(s)
}

names contains n if some n, _ in nodes

names contains c if some c, _ in interfaces

names contains name if {
	some iface in interfaces
	some name, _ in iface.inputs
}

# regorus fails a rule whose head reads a field the value lacks, so heads read only
# what the body has bound
names contains role if {
	some iface in interfaces
	some spec in iface.inputs
	role := spec.role
}

names contains type if {
	some iface in interfaces
	some spec in iface.inputs
	type := spec.type
}

# a parameter of the capability is a key of the request, of a decision and of the operation
names contains name if some name in parameters

# ---- interfaces: a component takes credentials and decisions, and outputs a credential or
# a decision

decision := "Decision"

# a credential type: no IO kind is one
credential_type(t) if {
	text(t)
	not t in {decision, "Capability"}
}

valid_input(spec) if {
	object.keys(spec) == {"type", "role"}
	credential_type(spec.type)
	text(spec.role)
}

# an input whose credentials the component checks against a key it supplies (key_checks)
valid_input(spec) if {
	object.keys(spec) == {"type", "role", "supplied_key"}
	credential_type(spec.type)
	text(spec.role)
	spec.supplied_key == true
}

# an input of the decisions of other nodes
valid_input(spec) if spec == {"type": decision}

takes_decisions(spec) if spec.type == decision

problems contains sprintf("component %v: an interface has exactly output, inputs and policy_data_schema", [c]) if {
	some c, iface in interfaces
	object.keys(iface) != {"output", "inputs", "policy_data_schema"}
}

valid_output(t) if credential_type(t)

valid_output(t) if t == decision

# the graph's capability makes the capability, from a decision
problems contains sprintf("component %v: output must be a credential type or Decision", [c]) if {
	some c, iface in interfaces
	not valid_output(iface.output)
}

problems contains sprintf("component %v: policy_data_schema must be an object", [c]) if {
	some c, iface in interfaces
	not is_object(iface.policy_data_schema)
}

problems contains sprintf("component %v input %v: an input is {type, role}, {type, role, supplied_key: true} or {type: Decision}", [c, name]) if {
	some c, iface in interfaces
	some name, spec in iface.inputs
	not valid_input(spec)
}

used contains component if {
	some node in nodes
	component := node.component
}

problems contains sprintf("component %v is not used by any node", [c]) if {
	some c, _ in interfaces
	not c in used
}

# ---- the graph and its nodes

problems contains "the graph has exactly version, name, nodes, capability and trusted_issuers" if {
	object.keys(policy) != {"version", "name", "nodes", "capability", "trusted_issuers"}
}

problems contains "version must be 4" if policy.version != 4

problems contains "name must be a non-empty string" if not text(policy.name)

problems contains sprintf("node %v has exactly component, inputs and policy_data", [n]) if {
	some n, node in nodes
	object.keys(node) != {"component", "inputs", "policy_data"}
}

problems contains sprintf("node %v uses unknown component %v", [n, node.component]) if {
	some n, node in nodes
	not interfaces[node.component]
}

problems contains sprintf("node %v: policy_data must be an object", [n]) if {
	some n, node in nodes
	not is_object(node.policy_data)
}

problems contains sprintf("node %v binds %v, component %v has %v", [n, sort(object.keys(node.inputs)), node.component, sort(object.keys(iface.inputs))]) if {
	some n, node in nodes
	iface := interfaces[node.component]
	object.keys(node.inputs) != object.keys(iface.inputs)
}

# ---- the capability: the operation the graph issues, the node whose decision it makes into
# the capability, and the parameters of the operation, which that decision admits

capability_shaped if {
	is_object(capability)
	object.keys(capability) == {"operation", "decision", "parameters"}
}

problems contains "the capability has exactly operation, decision and parameters" if not capability_shaped

problems contains "the capability's operation must be a non-empty string" if not text(capability.operation)

outputs_decision(n) if interfaces[nodes[n].component].output == decision

problems contains "the capability's decision must be a node that outputs a Decision" if {
	not outputs_decision(capability.decision)
}

problems contains "the capability's parameters must be a list of names" if not is_array(capability.parameters)

problems contains "the capability names each parameter once" if {
	count({p | some p in parameters}) != count(parameters)
}

# a decision's subject is whom the capability is about, not a parameter of the operation
problems contains "subject is not a parameter of the capability" if "subject" in parameters

# ---- sources: a credential input reads presented credentials or one node's output; a
# decision input reads the decisions of one or more nodes

input_spec(n, name) := interfaces[nodes[n].component].inputs[name]

valid_source(s) if s == presented

valid_source(s) if {
	is_object(s)
	object.keys(s) == {"from", "node", "accept_presented"}
	s.from == "node"
	text(s.node)
	is_boolean(s.accept_presented)
}

valid_decisions_source(s) if {
	is_object(s)
	object.keys(s) == {"from", "nodes"}
	s.from == "nodes"
	is_array(s.nodes)
	count(s.nodes) > 0
	count({n | some n in s.nodes}) == count(s.nodes)
	every n in s.nodes {
		text(n)
	}
}

problems contains sprintf("node %v input %v: a source is {from: presented} or {from: node, node, accept_presented}", [n, name]) if {
	some n, node in nodes
	some name, s in node.inputs
	not takes_decisions(input_spec(n, name))
	not valid_source(s)
}

problems contains sprintf("node %v input %v: a source of decisions is {from: nodes, nodes}, one or more nodes, each once", [n, name]) if {
	some n, node in nodes
	some name, s in node.inputs
	takes_decisions(input_spec(n, name))
	not valid_decisions_source(s)
}

# the nodes a source reads
read(s) := {s.node} if s.from == "node"

read(s) := ns if {
	s.from == "nodes"
	ns := {m | some m in s.nodes}
}

problems contains sprintf("node %v input %v reads unknown node %v", [n, name, m]) if {
	some n, node in nodes
	some name, s in node.inputs
	some m in read(s)
	not nodes[m]
}

problems contains sprintf("node %v input %v takes decisions, node %v outputs %v", [n, name, m, got]) if {
	some n, node in nodes
	some name, s in node.inputs
	takes_decisions(input_spec(n, name))
	some m in read(s)
	got := interfaces[nodes[m].component].output
	got != decision
}

problems contains sprintf("node %v input %v wants %v, node %v outputs %v", [n, name, want, s.node, got]) if {
	some n, node in nodes
	some name, s in node.inputs
	want := interfaces[node.component].inputs[name].type
	s.from == "node"
	got := interfaces[nodes[s.node].component].output
	got != want
}

problems contains sprintf("node %v input %v: an input the component checks against a key it supplies must be presented", [n, name]) if {
	some n, node in nodes
	some name, raw in node.inputs
	interfaces[node.component].inputs[name].supplied_key == true
	raw != presented
}

# ---- shape: no cycle, every node leads to the capability's decision

node_reads(node) := {m | some s in node.inputs; some m in read(s)}

deps[n] := node_reads(node) if some n, node in nodes

problems contains sprintf("node %v is in a cycle", [n]) if {
	some n, ds in deps
	n in graph.reachable(deps, ds)
}

leads_to_capability := graph.reachable(deps, {capability.decision})

problems contains sprintf("node %v does not lead to the capability", [n]) if {
	some n, _ in nodes
	not n in leads_to_capability
}

# ---- trusted issuers: one list for each type the graph may take presented and verify
# against the registry; an empty list leaves the choice to the registry

takes_presented(raw) if raw == presented

takes_presented(raw) if raw.accept_presented == true

registry_types contains type if {
	some node in nodes
	some name, raw in node.inputs
	takes_presented(raw)
	spec := interfaces[node.component].inputs[name]
	not spec.supplied_key
	type := spec.type
}

problems contains sprintf("trusted_issuers lists %v, the graph takes %v presented", [sort(object.keys(policy.trusted_issuers)), sort(registry_types)]) if {
	object.keys(policy.trusted_issuers) != registry_types
}

valid_issuers(dids) if {
	is_array(dids)
	every d in dids {
		text(d)
	}
}

problems contains sprintf("trusted_issuers of %v must be a list of DIDs", [t]) if {
	some t, dids in policy.trusted_issuers
	not valid_issuers(dids)
}

result := sort(problems)
