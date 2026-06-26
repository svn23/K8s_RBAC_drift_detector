package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/yourorg/rbacdrift/internal/policy"
	"github.com/yourorg/rbacdrift/internal/scoring"
)

var (
	ScanDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "rbacdrift_scan_duration_seconds",
		Help:    "Duration of a full RBAC scan.",
		Buckets: prometheus.DefBuckets,
	})

	FindingsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "rbacdrift_findings_total",
		Help: "Total findings by severity.",
	}, []string{"severity"})

	RiskScore = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "rbacdrift_risk_score",
		Help: "Current risk score per subject.",
	}, []string{"subject", "namespace", "kind"})

	PolicyViolationsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "rbacdrift_policy_violations_total",
		Help: "Total policy violations by object kind.",
	}, []string{"kind"})

	BaselineAgeSeconds = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "rbacdrift_baseline_age_seconds",
		Help: "Age in seconds of the oldest baseline entry.",
	})
)

// RecordFindings updates counters and risk-score gauges.
func RecordFindings(findings []scoring.Finding) {
	for _, f := range findings {
		FindingsTotal.WithLabelValues(string(f.Severity)).Inc()
		RiskScore.WithLabelValues(f.Subject.String(), f.Tuple.Namespace, f.Subject.Kind).Set(float64(f.Score))
	}
}

// RecordViolations increments the policy violation counter per object kind.
func RecordViolations(violations []policy.Violation) {
	for _, v := range violations {
		PolicyViolationsTotal.WithLabelValues(v.ObjectKind).Inc()
	}
}
