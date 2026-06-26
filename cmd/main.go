package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"sort"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/spf13/cobra"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/yourorg/rbacdrift/internal/alert"
	"github.com/yourorg/rbacdrift/internal/baseline"
	"github.com/yourorg/rbacdrift/internal/collector"
	"github.com/yourorg/rbacdrift/internal/export"
	"github.com/yourorg/rbacdrift/internal/metrics"
	"github.com/yourorg/rbacdrift/internal/permissions"
	"github.com/yourorg/rbacdrift/internal/policy"
	"github.com/yourorg/rbacdrift/internal/scoring"
)

var (
	kubeconfigPath string
	dbPath         string
	slackWebhook   string
	metricsAddr    string
)

func main() {
	root := &cobra.Command{Use: "rbacdrift", Short: "Kubernetes RBAC drift detector"}
	root.PersistentFlags().StringVar(&kubeconfigPath, "kubeconfig", os.Getenv("KUBECONFIG"), "path to kubeconfig")
	root.PersistentFlags().StringVar(&dbPath, "db", "rbacdrift.db", "path to bbolt database")
	root.PersistentFlags().StringVar(&slackWebhook, "slack-webhook", os.Getenv("SLACK_WEBHOOK"), "Slack incoming webhook URL")
	root.PersistentFlags().StringVar(&metricsAddr, "metrics-addr", ":9090", "Prometheus metrics listen address")

	root.AddCommand(
		baselineCaptureCmd(),
		scanCmd(),
		approveCmd(),
		explainCmd(),
		exportCmd(),
		watchCmd(),
		auditCmd(),
	)

	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// scanResult bundles the pipeline outputs so helpers can pass them around.
type scanResult struct {
	snap     *collector.Snapshot
	pm       permissions.PermissionMap
	deltas   []baseline.Delta
	findings []scoring.Finding
}

// pipeline runs collect → resolve → diff → score in one shot.
func pipeline(ctx context.Context, k8s kubernetes.Interface, store *baseline.Store) (*scanResult, error) {
	snap, err := collector.Collect(ctx, k8s)
	if err != nil {
		return nil, err
	}
	pm := permissions.Resolve(snap)
	elevated := permissions.ElevatedSubjects(pm)
	deltas, err := baseline.Diff(store, pm)
	if err != nil {
		return nil, err
	}
	findings := scoring.Score(deltas, elevated)
	return &scanResult{snap: snap, pm: pm, deltas: deltas, findings: findings}, nil
}

// runPolicyGate evaluates all ClusterRoles and ClusterRoleBindings through the OPA gate.
func runPolicyGate(ctx context.Context, gate *policy.Gate, snap *collector.Snapshot) ([]policy.Violation, error) {
	var violations []policy.Violation
	for _, cr := range snap.ClusterRoles {
		vs, err := gate.EvaluateRole(ctx, cr)
		if err != nil {
			return nil, err
		}
		violations = append(violations, vs...)
	}
	for _, crb := range snap.ClusterRoleBindings {
		vs, err := gate.EvaluateBinding(ctx, crb.Name, "ClusterRoleBinding", crb.Subjects)
		if err != nil {
			return nil, err
		}
		violations = append(violations, vs...)
	}
	return violations, nil
}

// --- baseline capture ---

func baselineCaptureCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "baseline capture",
		Short: "Snapshot current effective permissions as the trusted baseline",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			k8s, err := kubeClient()
			if err != nil {
				return err
			}
			snap, err := collector.Collect(ctx, k8s)
			if err != nil {
				return err
			}
			pm := permissions.Resolve(snap)
			store, err := baseline.Open(dbPath)
			if err != nil {
				return err
			}
			defer store.Close()
			if err := store.Capture(pm); err != nil {
				return err
			}
			fmt.Printf("baseline captured: %d subjects\n", len(pm))
			return nil
		},
	}
}

// --- scan ---

func scanCmd() *cobra.Command {
	var withPolicy bool
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Diff live state vs baseline, score risk, print report",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			start := time.Now()

			k8s, err := kubeClient()
			if err != nil {
				return err
			}
			store, err := baseline.Open(dbPath)
			if err != nil {
				return err
			}
			defer store.Close()

			res, err := pipeline(ctx, k8s, store)
			if err != nil {
				return err
			}

			metrics.ScanDuration.Observe(time.Since(start).Seconds())
			metrics.RecordFindings(res.findings)
			printFindings(res.findings)

			sl := slackClient()
			if sl != nil {
				_ = sl.SendFindings(res.findings)
			}

			if withPolicy {
				gate, err := policy.New(ctx, "")
				if err != nil {
					return err
				}
				violations, err := runPolicyGate(ctx, gate, res.snap)
				if err != nil {
					return err
				}
				metrics.RecordViolations(violations)
				printViolations(violations)
				if sl != nil {
					_ = sl.SendViolations(violations)
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&withPolicy, "policy", false, "also run OPA/Rego policy gate")
	return cmd
}

// --- approve ---

func approveCmd() *cobra.Command {
	var approvedBy, note string
	cmd := &cobra.Command{
		Use:   "approve <subject-key>",
		Short: "Promote an observed delta into the new baseline",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			k8s, err := kubeClient()
			if err != nil {
				return err
			}
			snap, err := collector.Collect(ctx, k8s)
			if err != nil {
				return err
			}
			pm := permissions.Resolve(snap)
			store, err := baseline.Open(dbPath)
			if err != nil {
				return err
			}
			defer store.Close()

			for key, tuples := range pm {
				if key.String() == args[0] {
					if err := store.Approve(key, tuples, approvedBy, note); err != nil {
						return err
					}
					fmt.Printf("approved: %s by %s\n", key.String(), approvedBy)
					return nil
				}
			}
			return fmt.Errorf("subject %q not found in live state", args[0])
		},
	}
	cmd.Flags().StringVar(&approvedBy, "by", "", "identity of approver (required)")
	cmd.Flags().StringVar(&note, "note", "", "approval justification note")
	_ = cmd.MarkFlagRequired("by")
	return cmd
}

// --- explain ---

func explainCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "explain <subject-key>",
		Short: "Print the full resolved effective-permission tree for one subject",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			k8s, err := kubeClient()
			if err != nil {
				return err
			}
			snap, err := collector.Collect(ctx, k8s)
			if err != nil {
				return err
			}
			pm := permissions.Resolve(snap)
			for key, tuples := range pm {
				if key.String() == args[0] {
					fmt.Printf("Subject: %s\n\n", key.String())
					fmt.Printf("%-20s %-40s %-15s %-25s %s\n", "VERB", "RESOURCE", "API GROUP", "NAMESPACE", "SOURCE")
					fmt.Println("------------------------------------------------------------------------")
					for _, t := range tuples {
						ns := t.Namespace
						if ns == "" {
							ns = "(cluster)"
						}
						fmt.Printf("%-20s %-40s %-15s %-25s %s\n", t.Verb, t.Resource, t.APIGroup, ns, t.Source)
					}
					return nil
				}
			}
			return fmt.Errorf("subject %q not found", args[0])
		},
	}
}

// --- export ---

func exportCmd() *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export findings for SIEM ingestion or reporting",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			k8s, err := kubeClient()
			if err != nil {
				return err
			}
			store, err := baseline.Open(dbPath)
			if err != nil {
				return err
			}
			defer store.Close()

			res, err := pipeline(ctx, k8s, store)
			if err != nil {
				return err
			}

			if format == "csv" {
				return export.WriteCSV(os.Stdout, res.findings)
			}
			return export.WriteJSON(os.Stdout, res.findings)
		},
	}
	cmd.Flags().StringVar(&format, "format", "json", "output format: json|ocsf|csv")
	return cmd
}

// --- audit ---

func auditCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "audit",
		Short: "Print the full approval audit log",
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := baseline.Open(dbPath)
			if err != nil {
				return err
			}
			defer store.Close()

			records, err := store.ListAudit()
			if err != nil {
				return err
			}
			if len(records) == 0 {
				fmt.Println("no audit records")
				return nil
			}
			// Sort by time ascending.
			sort.Slice(records, func(i, j int) bool {
				return records[i].At.Before(records[j].At)
			})
			fmt.Printf("%-30s %-40s %-20s %s\n", "TIME", "SUBJECT", "APPROVED BY", "NOTE")
			fmt.Println("---------------------------------------------------------------------------------------------")
			for _, r := range records {
				fmt.Printf("%-30s %-40s %-20s %s\n", r.At.Format(time.RFC3339), r.SubjectKey, r.ApprovedBy, r.Note)
			}
			return nil
		},
	}
}

// --- watch ---

func watchCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "watch",
		Short: "Long-running poll mode — near-real-time alerts as bindings change",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()

			go func() {
				http.Handle("/metrics", promhttp.Handler())
				_ = http.ListenAndServe(metricsAddr, nil)
			}()

			k8s, err := kubeClient()
			if err != nil {
				return err
			}
			store, err := baseline.Open(dbPath)
			if err != nil {
				return err
			}
			defer store.Close()

			sl := slackClient()
			fmt.Println("watching for RBAC changes (Ctrl-C to stop)...")

			ticker := time.NewTicker(60 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return nil
				case <-ticker.C:
					start := time.Now()
					res, err := pipeline(ctx, k8s, store)
					if err != nil {
						fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
						continue
					}
					metrics.ScanDuration.Observe(time.Since(start).Seconds())
					metrics.RecordFindings(res.findings)
					if len(res.findings) > 0 {
						printFindings(res.findings)
						if sl != nil {
							_ = sl.SendFindings(res.findings)
						}
					}
					if age, err := store.BaselineAge(); err == nil && age > 0 {
						metrics.BaselineAgeSeconds.Set(age.Seconds())
					}
				}
			}
		},
	}
}

// --- helpers ---

func kubeClient() (kubernetes.Interface, error) {
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfigPath)
	if err != nil {
		return nil, fmt.Errorf("build kubeconfig: %w", err)
	}
	return kubernetes.NewForConfig(cfg)
}

func slackClient() *alert.Slack {
	if slackWebhook == "" {
		return nil
	}
	return alert.NewSlack(slackWebhook)
}

func printFindings(findings []scoring.Finding) {
	if len(findings) == 0 {
		fmt.Println("no drift detected")
		return
	}
	fmt.Printf("\n%-10s %-5s %-35s %-10s %-15s %-25s %-20s %s\n",
		"SEVERITY", "SCORE", "SUBJECT", "VERB", "RESOURCE", "NAMESPACE", "RULE", "SOURCE")
	fmt.Println("---------------------------------------------------------------------------------------------------------------------------------------")
	for _, f := range findings {
		ns := f.Tuple.Namespace
		if ns == "" {
			ns = "(cluster)"
		}
		fmt.Printf("%-10s %-5d %-35s %-10s %-15s %-25s %-20s %s\n",
			f.Severity, f.Score, f.Subject.String(), f.Tuple.Verb, f.Tuple.Resource, ns, f.RuleLabel, f.Tuple.Source)
	}
	fmt.Println()
}

func printViolations(violations []policy.Violation) {
	if len(violations) == 0 {
		fmt.Println("no policy violations")
		return
	}
	fmt.Println("\n--- POLICY VIOLATIONS ---")
	for _, v := range violations {
		fmt.Printf("[%s/%s] %s\n", v.ObjectKind, v.ObjectName, v.Message)
	}
	fmt.Println()
}
