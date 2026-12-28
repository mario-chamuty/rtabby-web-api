ALTER TABLE configs ADD COLUMN revision INTEGER NOT NULL DEFAULT 1;
ALTER TABLE configs ADD COLUMN settings_revision INTEGER NOT NULL DEFAULT 1;
ALTER TABLE configs ADD COLUMN flutabby MEDIUMTEXT NOT NULL DEFAULT '{}';

CREATE TABLE config_history (
    config_id INTEGER NOT NULL,
    kind VARCHAR(16) NOT NULL,
    revision INTEGER NOT NULL,
    content MEDIUMTEXT NOT NULL,
    saved_at DATETIME NOT NULL,
    PRIMARY KEY (config_id, kind, revision),
    FOREIGN KEY (config_id) REFERENCES configs(id) ON DELETE CASCADE
);

CREATE TABLE managed_users (
    id VARCHAR(36) NOT NULL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    external_id VARCHAR(191) NULL UNIQUE,
    username VARCHAR(191) NULL UNIQUE,
    in_group BOOLEAN NOT NULL DEFAULT TRUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- SQLite may have foreign_keys disabled on pooled connections.
CREATE TRIGGER remove_config_history AFTER DELETE ON configs
BEGIN
    DELETE FROM config_history WHERE config_id = OLD.id;
END;
