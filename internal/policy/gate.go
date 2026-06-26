package policy

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/open-policy-agent/opa/rego"
	rbacv1 "k8s.io/api/rbac/v1"
)

//go:embed rbac.rego
var defaultPolicy string

// Violation is a policy denial message tied to its source object.
type Violation struct {
	ObjectName string
	ObjectKind string
	Message    string
}

// Gate holds a pre-compiled Rego query to amortise parse+compile cost.
type Gate struct {
	pq rego.PreparedEvalQuery
}

// New creates a Gate and compiles the Rego query once.
func New(ctx context.Context, customPolicy string) (*Gate, error) {
	p := defaultPolicy
	if customPolicy != "" {
		p = customPolicy
	}
	pq, err := rego.New(
		rego.Query("data.rbacdrift.policies.deny"),
		rego.Module("rbac.rego", p),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("compile policy: %w", err)
	}
	return &Gate{pq: pq}, nil
}

// EvaluateRole runs the compiled policy against a ClusterRole.
func (g *Gate) EvaluateRole(ctx context.Context, cr rbacv1.ClusterRole) ([]Violation, error) {
	return g.eval(ctx, map[string]interface{}{"role": cr}, cr.Name, "ClusterRole")
}

// EvaluateBinding runs the compiled policy against a binding.
func (g *Gate) EvaluateBinding(ctx context.Context, name, kind string, subjects []rbacv1.Subject) ([]Violation, error) {
	input := map[string]interface{}{
		"binding": map[string]interface{}{
			"metadata": map[string]string{"name": name},
			"subjects": subjects,
		},
	}
	return g.eval(ctx, input, name, kind)
}

func (g *Gate) eval(ctx context.Context, input map[string]interface{}, objName, objKind string) ([]Violation, error) {
	rs, err := g.pq.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, nil
	}
	var violations []Violation
	for _, expr := range rs[0].Expressions {
		set, ok := expr.Value.([]interface{})
		if !ok {
			continue
		}
		for _, v := range set {
			if msg, ok := v.(string); ok {
				violations = append(violations, Violation{ObjectName: objName, ObjectKind: objKind, Message: msg})
			}
		}
	}
	return violations, nil
}
