package alert

import (
	"fmt"
	"strings"

	slackgo "github.com/slack-go/slack"

	"github.com/yourorg/rbacdrift/internal/policy"
	"github.com/yourorg/rbacdrift/internal/scoring"
)

const slackBlockLimit = 50

// Slack sends alerts via webhook.
type Slack struct{ webhookURL string }

func NewSlack(webhookURL string) *Slack { return &Slack{webhookURL: webhookURL} }

// SendFindings posts critical/high findings as a single batched Slack call.
func (s *Slack) SendFindings(findings []scoring.Finding) error {
	var blocks []slackgo.Block
	for _, f := range findings {
		if f.Severity != scoring.SeverityCritical && f.Severity != scoring.SeverityHigh {
			continue
		}
		emoji := ":rotating_light:"
		if f.Severity == scoring.SeverityHigh {
			emoji = ":warning:"
		}
		ns := f.Tuple.Namespace
		if ns == "" {
			ns = "cluster-scoped"
		}
		text := fmt.Sprintf("%s *[%s] %s* — `%s %s/%s` in `%s` (score: %d, rule: %s, source: %s)",
			emoji, strings.ToUpper(string(f.Severity)), f.Subject.String(),
			f.Tuple.Verb, f.Tuple.APIGroup, f.Tuple.Resource,
			ns, f.Score, f.RuleLabel, f.Tuple.Source,
		)
		blocks = append(blocks, slackgo.NewSectionBlock(
			slackgo.NewTextBlockObject("mrkdwn", text, false, false), nil, nil,
		))
		if len(blocks) >= slackBlockLimit {
			break
		}
	}
	return s.post(blocks)
}

// SendViolations posts policy violations as a single batched Slack call.
func (s *Slack) SendViolations(violations []policy.Violation) error {
	var blocks []slackgo.Block
	for _, v := range violations {
		text := fmt.Sprintf(":shield: *[POLICY] %s/%s* — %s", v.ObjectKind, v.ObjectName, v.Message)
		blocks = append(blocks, slackgo.NewSectionBlock(
			slackgo.NewTextBlockObject("mrkdwn", text, false, false), nil, nil,
		))
		if len(blocks) >= slackBlockLimit {
			break
		}
	}
	return s.post(blocks)
}

func (s *Slack) post(blocks []slackgo.Block) error {
	if len(blocks) == 0 {
		return nil
	}
	return slackgo.PostWebhook(s.webhookURL, &slackgo.WebhookMessage{
		Blocks: &slackgo.Blocks{BlockSet: blocks},
	})
}
