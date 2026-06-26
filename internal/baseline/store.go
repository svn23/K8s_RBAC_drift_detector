package baseline

import (
	"encoding/json"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/yourorg/rbacdrift/internal/permissions"
)

var (
	bucketBaseline = []byte("baseline")
	bucketAudit    = []byte("audit")
)

// Entry stores a subject's hashed + serialized permission state.
type Entry struct {
	Hash    string               `json:"hash"`
	Tuples  []permissions.Tuple  `json:"tuples"`
	CapturedAt time.Time         `json:"capturedAt"`
}

// AuditRecord is written when a delta is approved.
type AuditRecord struct {
	SubjectKey string    `json:"subject"`
	ApprovedBy string    `json:"approvedBy"`
	At         time.Time `json:"at"`
	Note       string    `json:"note"`
}

// Store wraps a bbolt database.
type Store struct{ db *bolt.DB }

// Open opens (or creates) the bbolt database at path.
func Open(path string) (*Store, error) {
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketBaseline, bucketAudit} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	return &Store{db: db}, err
}

func (s *Store) Close() error { return s.db.Close() }

// Capture writes the full permission map as the new baseline.
func (s *Store) Capture(pm permissions.PermissionMap) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketBaseline)
		now := time.Now().UTC()
		for key, tuples := range pm {
			entry := Entry{Hash: permissions.Hash(tuples), Tuples: tuples, CapturedAt: now}
			data, err := json.Marshal(entry)
			if err != nil {
				return err
			}
			if err := b.Put([]byte(key.String()), data); err != nil {
				return err
			}
		}
		return nil
	})
}

// GetEntry returns the baseline entry for a subject, or nil if absent.
func (s *Store) GetEntry(key permissions.SubjectKey) (*Entry, error) {
	var entry Entry
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketBaseline).Get([]byte(key.String()))
		if v == nil {
			return nil
		}
		return json.Unmarshal(v, &entry)
	})
	if err != nil {
		return nil, err
	}
	if entry.Hash == "" {
		return nil, nil
	}
	return &entry, nil
}

// Approve promotes the current live tuples as the new baseline for a subject.
func (s *Store) Approve(key permissions.SubjectKey, tuples []permissions.Tuple, approvedBy, note string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		now := time.Now().UTC()
		entry := Entry{Hash: permissions.Hash(tuples), Tuples: tuples, CapturedAt: now}
		data, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		if err := tx.Bucket(bucketBaseline).Put([]byte(key.String()), data); err != nil {
			return err
		}
		rec := AuditRecord{SubjectKey: key.String(), ApprovedBy: approvedBy, At: now, Note: note}
		recData, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		auditKey := fmt.Sprintf("%s:%d", key.String(), now.UnixNano())
		return tx.Bucket(bucketAudit).Put([]byte(auditKey), recData)
	})
}

// BaselineAge returns the oldest CapturedAt across all entries, useful for staleness alerting.
func (s *Store) BaselineAge() (time.Duration, error) {
	var oldest time.Time
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketBaseline).ForEach(func(_, v []byte) error {
			var e Entry
			if err := json.Unmarshal(v, &e); err != nil {
				return nil
			}
			if oldest.IsZero() || e.CapturedAt.Before(oldest) {
				oldest = e.CapturedAt
			}
			return nil
		})
	})
	if err != nil || oldest.IsZero() {
		return 0, err
	}
	return time.Since(oldest), nil
}

// ListAudit returns the full audit log (all approval records), ordered by timestamp.
func (s *Store) ListAudit() ([]AuditRecord, error) {
	var records []AuditRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketAudit).ForEach(func(_, v []byte) error {
			var rec AuditRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return nil // skip malformed
			}
			records = append(records, rec)
			return nil
		})
	})
	return records, err
}
