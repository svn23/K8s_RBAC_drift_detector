package rbacdrift.policies

deny[msg] {
  some rule in input.role.rules
  rule.verbs[_] == "*"
  msg := sprintf("ClusterRole %s grants wildcard verb on resources %v", [input.role.metadata.name, rule.resources])
}

deny[msg] {
  some rule in input.role.rules
  rule.resources[_] == "*"
  msg := sprintf("ClusterRole %s grants wildcard resource", [input.role.metadata.name])
}

deny[msg] {
  some rule in input.role.rules
  rule.verbs[_] == "escalate"
  not startswith(input.role.metadata.name, "system:")
  msg := sprintf("Non-system ClusterRole %s grants escalate verb", [input.role.metadata.name])
}

deny[msg] {
  some rule in input.role.rules
  rule.verbs[_] == "bind"
  not startswith(input.role.metadata.name, "system:")
  msg := sprintf("Non-system ClusterRole %s grants bind verb", [input.role.metadata.name])
}

deny[msg] {
  input.binding.subjects[_].name == "system:anonymous"
  msg := sprintf("Binding %s grants access to system:anonymous", [input.binding.metadata.name])
}

deny[msg] {
  input.binding.subjects[_].name == "system:unauthenticated"
  msg := sprintf("Binding %s grants access to system:unauthenticated", [input.binding.metadata.name])
}

deny[msg] {
  some rule in input.role.rules
  rule.verbs[_] == "impersonate"
  msg := sprintf("Role %s grants impersonate verb", [input.role.metadata.name])
}
