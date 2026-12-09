package database

import (
	"database/sql"

	"github.com/alastria/isbe-onboarding/internal/errl"
)

func init() {
	RegisterMigration("20261209T100000", migration_up_20261209T100000, nil)
}

// migration_up_20261209T100000 adds the table that makes the acceptance of the contract idempotent
// (see contract_acceptances.go, ISBECORE-633). Existing registrations have no row: they are treated
// as completed onboardings.
func migration_up_20261209T100000(d *Database, tx *sql.Tx) error {
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS contract_acceptances (
		organization_identifier TEXT PRIMARY KEY,
		auth_code_sha256 TEXT NOT NULL,
		certificate_sha256 TEXT NOT NULL,
		registered INTEGER NOT NULL DEFAULT 0,
		tmf_done INTEGER NOT NULL DEFAULT 0,
		powers TEXT NOT NULL DEFAULT '',
		lease_owner TEXT NOT NULL DEFAULT '',
		lease_until INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		return errl.Errorf("creating table contract_acceptances: %w", err)
	}
	return nil
}
