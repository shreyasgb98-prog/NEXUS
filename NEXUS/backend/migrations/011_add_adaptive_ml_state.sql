-- Migration 011: Adaptive ML Parameters and Calibration Audit Log
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS adaptive_model_params (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    ewma_alpha REAL NOT NULL DEFAULT 0.9,
    z_threshold REAL NOT NULL DEFAULT 3.5,
    ml_enabled INTEGER NOT NULL DEFAULT 1,
    ml_weight REAL NOT NULL DEFAULT 0.35,
    ml_contamination REAL NOT NULL DEFAULT 0.03,
    ml_sample_count INTEGER NOT NULL DEFAULT 0,
    last_trained_at_ms INTEGER NOT NULL DEFAULT 0,
    last_calibration_source TEXT NOT NULL DEFAULT 'default',
    last_calibration_reason TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

INSERT OR IGNORE INTO adaptive_model_params (id) VALUES (1);

CREATE TABLE IF NOT EXISTS calibration_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    prev_alpha REAL NOT NULL,
    new_alpha REAL NOT NULL,
    prev_z REAL NOT NULL,
    new_z REAL NOT NULL,
    fp_rate REAL NOT NULL DEFAULT 0.0,
    sample_count INTEGER NOT NULL DEFAULT 0,
    rationale TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_calibration_audit_created ON calibration_audit_log(created_at_ms);
