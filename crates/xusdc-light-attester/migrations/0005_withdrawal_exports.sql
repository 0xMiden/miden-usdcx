-- Start with the complete withdrawal history when export is first enabled.
ALTER TABLE attester_state ADD COLUMN last_exported_seq INTEGER NOT NULL DEFAULT 0
    CHECK (last_exported_seq >= 0);
