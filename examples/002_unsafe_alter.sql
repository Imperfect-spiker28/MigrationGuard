-- Example unsafe migration for testing
ALTER TABLE users ADD COLUMN role TEXT NOT NULL;
CREATE INDEX idx_users_role ON users (role);
DROP TABLE legacy_sessions;
