-- Migration 012: Enforce unique (window_id, data_source) rows in telemetry_windows
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

DELETE FROM telemetry_windows
WHERE id NOT IN (
    SELECT MAX(id)
    FROM telemetry_windows
    GROUP BY window_id, data_source
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_telemetry_unique_win_src
ON telemetry_windows(window_id, data_source);
