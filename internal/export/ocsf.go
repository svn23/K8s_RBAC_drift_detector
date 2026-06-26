package export

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/yourorg/rbacdrift/internal/scoring"
)

// OCSFEvent is a minimal OCSF account-change / entity-management event.
type OCSFEvent struct {
	ClassUID   int       `json:"class_uid"`   // 3001 = Account Change
	ActivityID int       `json:"activity_id"` // 3 = Assign Privileges
	Time       int64     `json:"time"`
	Severity   string    `json:"severity"`
	Message    string    `json:"message"`
	Actor      OCSFActor `json:"actor"`
	Target     OCSFActor `json:"target"`
	Metadata   OCSFMeta  `json:"metadata"`
}

type OCSFActor struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type OCSFMeta struct {
	Product    string `json:"product"`
	Version    string `json:"version"`
	Source     string `json:"source"`
	Namespace  string `json:"namespace,omitempty"`
	APIGroup   string `json:"api_group"`
	Resource   string `json:"resource"`
	Verb       string `json:"verb"`
	RiskScore  int    `json:"risk_score"`
}

// WriteJSON writes findings as a JSON array of OCSF events.
func WriteJSON(w io.Writer, findings []scoring.Finding) error {
	events := toOCSF(findings)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(events)
}

// WriteCSV writes findings as CSV rows.
func WriteCSV(w io.Writer, findings []scoring.Finding) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"subject", "kind", "namespace", "verb", "apiGroup", "resource", "source", "score", "severity", "isNew"})
	for _, f := range findings {
		_ = cw.Write([]string{
			f.Subject.Name,
			f.Subject.Kind,
			f.Tuple.Namespace,
			f.Tuple.Verb,
			f.Tuple.APIGroup,
			f.Tuple.Resource,
			f.Tuple.Source,
			fmt.Sprintf("%d", f.Score),
			string(f.Severity),
			fmt.Sprintf("%t", f.IsNew),
		})
	}
	cw.Flush()
	return cw.Error()
}

func toOCSF(findings []scoring.Finding) []OCSFEvent {
	events := make([]OCSFEvent, 0, len(findings))
	now := time.Now().UnixMilli()
	for _, f := range findings {
		events = append(events, OCSFEvent{
			ClassUID:   3001,
			ActivityID: 3,
			Time:       now,
			Severity:   string(f.Severity),
			Message:    fmt.Sprintf("RBAC drift: %s gained %s on %s/%s", f.Subject.String(), f.Tuple.Verb, f.Tuple.APIGroup, f.Tuple.Resource),
			Actor:      OCSFActor{Name: "rbacdrift", Type: "tool"},
			Target:     OCSFActor{Name: f.Subject.Name, Type: f.Subject.Kind},
			Metadata: OCSFMeta{
				Product:   "rbacdrift",
				Version:   "v0.1",
				Source:    f.Tuple.Source,
				Namespace: f.Tuple.Namespace,
				APIGroup:  f.Tuple.APIGroup,
				Resource:  f.Tuple.Resource,
				Verb:      f.Tuple.Verb,
				RiskScore: f.Score,
			},
		})
	}
	return events
}
