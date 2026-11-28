-- Migration 010: Write-only encrypted AI Provider Vault and Admin PIN configuration
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS ai_provider_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    active_provider TEXT NOT NULL DEFAULT 'ollama',
    active_model TEXT NOT NULL DEFAULT 'llama3.2',
    ollama_url TEXT NOT NULL DEFAULT 'http://localhost:11434',
    ollama_model TEXT NOT NULL DEFAULT 'llama3.2',
    admin_pin_hash TEXT,
    admin_pin_salt TEXT,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ai_provider_keys (
    provider TEXT PRIMARY KEY,
    encrypted_key TEXT NOT NULL,
    masked_hint TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

INSERT OR IGNORE INTO ai_provider_config (id) VALUES (1);
