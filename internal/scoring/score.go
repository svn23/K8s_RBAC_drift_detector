package scoring

import (
	"strings"

	"github.com/yourorg/rbacdrift/internal/baseline"
	"github.com/yourorg/rbacdrift/internal/permissions"
)

// Severity bands.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Finding is a scored, attributed permission grant.
type Finding struct {
	Subject   permissions.SubjectKey
	Tuple     permissions.Tuple
	Score     int
	Severity  Severity
	IsNew     bool
	RuleLabel string
}

// Score produces findings for each added tuple in a delta slice.
// elevatedSubjects should be pre-computed via permissions.ElevatedSubjects.
func Score(deltas []baseline.Delta, elevatedSubjects map[permissions.SubjectKey]bool) []Finding {
	var findings []Finding
	for _, d := range deltas {
		for _, t := range d.Added {
			if f, ok := scoreOne(t, d.Subject, d.IsNew, elevatedSubjects[d.Subject]); ok {
				findings = append(findings, f)
			}
		}
	}
	return findings
}

// scoreOne returns a Finding and true if the tuple matches any weight rule.
// Tuples that match no rule (weight==0) are skipped — they are not findings.
func scoreOne(t permissions.Tuple, subj permissions.SubjectKey, isNew, alreadyElevated bool) (Finding, bool) {
	weight, label := matchWeight(t)
	if weight == 0 {
		return Finding{}, false
	}

	score := weight * 10
	if t.Namespace == "" {
		score += 10 // cluster-scope bonus
	}
	score += subjectBonus(subj, alreadyElevated)

	ff := 0.7
	if isNew {
		ff = 1.0
	}
	score = int(float64(min(score, 100)) * ff)

	return Finding{
		Subject:   subj,
		Tuple:     t,
		Score:     score,
		Severity:  band(score),
		IsNew:     isNew,
		RuleLabel: label,
	}, true
}

type weightEntry struct {
	matchFn func(permissions.Tuple) bool
	weight  int
	label   string
}

var weightTable = []weightEntry{
	{func(t permissions.Tuple) bool {
		return t.Verb == "*" || t.Resource == "*" || t.APIGroup == "*"
	}, 10, "wildcard grant"},
	{func(t permissions.Tuple) bool { return t.Verb == "escalate" }, 10, "escalate verb"},
	{func(t permissions.Tuple) bool { return t.Verb == "bind" }, 9, "bind verb"},
	{func(t permissions.Tuple) bool {
		return t.Verb == "impersonate" && (t.Resource == "users" || t.Resource == "groups" || t.Resource == "serviceaccounts")
	}, 9, "impersonate"},
	{func(t permissions.Tuple) bool {
		return t.Verb == "create" && (t.Resource == "rolebindings" || t.Resource == "clusterrolebindings")
	}, 8, "create bindings"},
	{func(t permissions.Tuple) bool {
		return (t.Verb == "create" || t.Verb == "patch") &&
			(t.Resource == "validatingwebhookconfigurations" || t.Resource == "mutatingwebhookconfigurations")
	}, 8, "webhook config write"},
	{func(t permissions.Tuple) bool {
		return (t.Verb == "exec" || t.Verb == "attach") && t.Resource == "pods"
	}, 8, "pod exec/attach"},
	{func(t permissions.Tuple) bool {
		return (t.Verb == "get" || t.Verb == "list" || t.Verb == "watch") && t.Resource == "secrets" && t.Namespace == ""
	}, 7, "cluster-scoped secrets read"},
	{func(t permissions.Tuple) bool {
		return t.Verb == "create" && t.Resource == "pods"
	}, 7, "pod creation"},
	{func(t permissions.Tuple) bool {
		return (t.Verb == "patch" || t.Verb == "update") &&
			(t.Resource == "deployments" || t.Resource == "daemonsets")
	}, 5, "workload write"},
	{func(t permissions.Tuple) bool {
		return (t.Verb == "get" || t.Verb == "list" || t.Verb == "watch") &&
			(t.Resource == "pods" || t.Resource == "deployments" || t.Resource == "configmaps")
	}, 2, "discovery/recon"},
}

func matchWeight(t permissions.Tuple) (int, string) {
	for _, e := range weightTable {
		if e.matchFn(t) {
			return e.weight, e.label
		}
	}
	return 0, ""
}

func subjectBonus(subj permissions.SubjectKey, alreadyElevated bool) int {
	bonus := 0
	switch subj.Name {
	case "system:anonymous", "system:unauthenticated":
		bonus += 20
	default:
		if subj.Kind == "ServiceAccount" && strings.EqualFold(subj.Name, "default") {
			bonus += 10
		}
	}
	if alreadyElevated {
		bonus += 10
	}
	return bonus
}

func band(score int) Severity {
	switch {
	case score >= 80:
		return SeverityCritical
	case score >= 60:
		return SeverityHigh
	case score >= 35:
		return SeverityMedium
	case score >= 15:
		return SeverityLow
	default:
		return SeverityInfo
	}
}
