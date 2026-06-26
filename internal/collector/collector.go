package collector

import (
	"context"
	"fmt"
	"sync"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Snapshot holds a point-in-time view of all RBAC objects.
type Snapshot struct {
	Roles               []rbacv1.Role
	ClusterRoles        []rbacv1.ClusterRole
	RoleBindings        []rbacv1.RoleBinding
	ClusterRoleBindings []rbacv1.ClusterRoleBinding
}

// Collect fetches the full RBAC state from the cluster in parallel.
func Collect(ctx context.Context, client kubernetes.Interface) (*Snapshot, error) {
	var (
		snap Snapshot
		mu   sync.Mutex
		firstErr error
		wg  sync.WaitGroup
	)

	type fetchFn func() error
	fetchers := []fetchFn{
		func() error {
			list, err := client.RbacV1().Roles("").List(ctx, metav1.ListOptions{})
			if err != nil {
				return fmt.Errorf("list roles: %w", err)
			}
			mu.Lock()
			snap.Roles = list.Items
			mu.Unlock()
			return nil
		},
		func() error {
			list, err := client.RbacV1().ClusterRoles().List(ctx, metav1.ListOptions{})
			if err != nil {
				return fmt.Errorf("list clusterroles: %w", err)
			}
			mu.Lock()
			snap.ClusterRoles = list.Items
			mu.Unlock()
			return nil
		},
		func() error {
			list, err := client.RbacV1().RoleBindings("").List(ctx, metav1.ListOptions{})
			if err != nil {
				return fmt.Errorf("list rolebindings: %w", err)
			}
			mu.Lock()
			snap.RoleBindings = list.Items
			mu.Unlock()
			return nil
		},
		func() error {
			list, err := client.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
			if err != nil {
				return fmt.Errorf("list clusterrolebindings: %w", err)
			}
			mu.Lock()
			snap.ClusterRoleBindings = list.Items
			mu.Unlock()
			return nil
		},
	}

	wg.Add(len(fetchers))
	for _, fn := range fetchers {
		fn := fn
		go func() {
			defer wg.Done()
			if err := fn(); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return &snap, nil
}
