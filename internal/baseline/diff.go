package baseline

import (
	"encoding/json"

	bolt "go.etcd.io/bbolt"

	"github.com/yourorg/rbacdrift/internal/permissions"
)

// Delta holds added and removed tuples for one subject.
type Delta struct {
	Subject permissions.SubjectKey
	Added   []permissions.Tuple
	Removed []permissions.Tuple
	IsNew   bool // subject absent from baseline entirely
}

// Diff computes per-subject deltas between the baseline store and the live permission map.
// All baseline lookups are batched inside a single read transaction.
func Diff(store *Store, live permissions.PermissionMap) ([]Delta, error) {
	// Collect all keys we need to look up.
	keys := make([]permissions.SubjectKey, 0, len(live))
	for key := range live {
		keys = append(keys, key)
	}

	// Fetch all baseline entries in one read transaction.
	entries := make(map[permissions.SubjectKey]*Entry, len(keys))
	err := store.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketBaseline)
		for _, key := range keys {
			v := b.Get([]byte(key.String()))
			if v == nil {
				continue
			}
			var e Entry
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			if e.Hash != "" {
				entries[key] = &e
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	var deltas []Delta
	for key, liveTuples := range live {
		entry := entries[key]
		if entry == nil {
			deltas = append(deltas, Delta{Subject: key, Added: liveTuples, IsNew: true})
			continue
		}
		if permissions.Hash(liveTuples) == entry.Hash {
			continue
		}
		added := tupleDiff(liveTuples, entry.Tuples)
		removed := tupleDiff(entry.Tuples, liveTuples)
		if len(added) > 0 || len(removed) > 0 {
			deltas = append(deltas, Delta{Subject: key, Added: added, Removed: removed})
		}
	}
	return deltas, nil
}

// tupleDiff returns elements in a that are not in b (by apiGroup/resource/verb/namespace key).
func tupleDiff(a, b []permissions.Tuple) []permissions.Tuple {
	set := make(map[string]struct{}, len(b))
	for _, t := range b {
		set[tupleMatchKey(t)] = struct{}{}
	}
	var out []permissions.Tuple
	for _, t := range a {
		if _, ok := set[tupleMatchKey(t)]; !ok {
			out = append(out, t)
		}
	}
	return out
}

func tupleMatchKey(t permissions.Tuple) string {
	return t.APIGroup + "|" + t.Resource + "|" + t.Verb + "|" + t.Namespace
}
