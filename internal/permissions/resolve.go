package permissions

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/yourorg/rbacdrift/internal/collector"
)

// Tuple is a normalized (apiGroup, resource, verb, scope) permission grant.
type Tuple struct {
	APIGroup  string `json:"apiGroup"`
	Resource  string `json:"resource"`
	Verb      string `json:"verb"`
	Namespace string `json:"namespace"` // "" = cluster-scoped
	Source    string `json:"source"`    // Role/ClusterRole name that introduced it
}

// SubjectKey uniquely identifies a subject.
type SubjectKey struct {
	Kind      string
	Name      string
	Namespace string // for ServiceAccounts
}

func (s SubjectKey) String() string {
	if s.Namespace != "" {
		return s.Kind + "/" + s.Namespace + "/" + s.Name
	}
	return s.Kind + "/" + s.Name
}

// PermissionMap maps each subject to its full resolved tuple set.
type PermissionMap map[SubjectKey][]Tuple

// Resolve builds the effective PermissionMap from a snapshot.
func Resolve(snap *collector.Snapshot) PermissionMap {
	crRules := resolveClusterRoles(snap.ClusterRoles)
	// Index namespace Roles by "namespace/name" for O(1) lookup.
	roleIndex := make(map[string][]rbacv1.PolicyRule, len(snap.Roles))
	for _, r := range snap.Roles {
		roleIndex[r.Namespace+"/"+r.Name] = r.Rules
	}

	pm := make(PermissionMap)

	for _, crb := range snap.ClusterRoleBindings {
		rules := rulesForRef(crb.RoleRef, roleIndex, crRules, "")
		for _, subj := range crb.Subjects {
			key := subjectKey(subj)
			pm[key] = append(pm[key], expandRules(rules, "", crb.RoleRef.Name)...)
		}
	}

	for _, rb := range snap.RoleBindings {
		ns := rb.Namespace
		rules := rulesForRef(rb.RoleRef, roleIndex, crRules, ns)
		for _, subj := range rb.Subjects {
			key := subjectKey(subj)
			pm[key] = append(pm[key], expandRules(rules, ns, rb.RoleRef.Name)...)
		}
	}

	for k, tuples := range pm {
		pm[k] = dedupe(tuples)
	}
	return pm
}

// ElevatedSubjects returns a set of subjects that already hold high-weight permissions,
// used by the scorer to apply the compounding-risk bonus.
func ElevatedSubjects(pm PermissionMap) map[SubjectKey]bool {
	elevated := make(map[SubjectKey]bool)
	for key, tuples := range pm {
		for _, t := range tuples {
			if t.Verb == "*" || t.Resource == "*" || t.Verb == "escalate" || t.Verb == "bind" || t.Verb == "impersonate" {
				elevated[key] = true
				break
			}
		}
	}
	return elevated
}

// Hash returns a stable SHA-256 of the sorted tuple set for a subject.
func Hash(tuples []Tuple) string {
	sorted := make([]Tuple, len(tuples))
	copy(sorted, tuples)
	sort.Slice(sorted, func(i, j int) bool {
		return tupleKey(sorted[i]) < tupleKey(sorted[j])
	})
	b, _ := json.Marshal(sorted)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func resolveClusterRoles(crs []rbacv1.ClusterRole) map[string][]rbacv1.PolicyRule {
	out := make(map[string][]rbacv1.PolicyRule, len(crs))
	for _, cr := range crs {
		out[cr.Name] = cr.Rules
	}
	for _, cr := range crs {
		if cr.AggregationRule == nil {
			continue
		}
		var aggregated []rbacv1.PolicyRule
		for _, sel := range cr.AggregationRule.ClusterRoleSelectors {
			selector, err := metav1.LabelSelectorAsSelector(&sel)
			if err != nil {
				continue
			}
			for _, other := range crs {
				if other.Name != cr.Name && selector.Matches(labels.Set(other.Labels)) {
					aggregated = append(aggregated, other.Rules...)
				}
			}
		}
		out[cr.Name] = append(out[cr.Name], aggregated...)
	}
	return out
}

func rulesForRef(
	ref rbacv1.RoleRef,
	roleIndex map[string][]rbacv1.PolicyRule,
	crRules map[string][]rbacv1.PolicyRule,
	ns string,
) []rbacv1.PolicyRule {
	switch ref.Kind {
	case "ClusterRole":
		return crRules[ref.Name]
	case "Role":
		return roleIndex[ns+"/"+ref.Name]
	}
	return nil
}

func expandRules(rules []rbacv1.PolicyRule, ns, source string) []Tuple {
	var out []Tuple
	for _, rule := range rules {
		apiGroups := rule.APIGroups
		if len(apiGroups) == 0 {
			apiGroups = []string{""}
		}
		resources := rule.Resources
		if len(resources) == 0 {
			resources = []string{"*"}
		}
		for _, ag := range apiGroups {
			for _, res := range resources {
				for _, verb := range rule.Verbs {
					out = append(out, Tuple{APIGroup: ag, Resource: res, Verb: verb, Namespace: ns, Source: source})
				}
			}
		}
	}
	return out
}

func subjectKey(s rbacv1.Subject) SubjectKey {
	return SubjectKey{Kind: s.Kind, Name: s.Name, Namespace: s.Namespace}
}

func tupleKey(t Tuple) string {
	return t.APIGroup + "|" + t.Resource + "|" + t.Verb + "|" + t.Namespace
}

func dedupe(ts []Tuple) []Tuple {
	seen := make(map[string]struct{}, len(ts))
	out := make([]Tuple, 0, len(ts))
	for _, t := range ts {
		k := tupleKey(t) + "|" + t.Source
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			out = append(out, t)
		}
	}
	return out
}
