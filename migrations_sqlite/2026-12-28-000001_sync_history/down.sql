DROP TRIGGER remove_config_history;
DROP TABLE managed_users;
DROP TABLE config_history;
ALTER TABLE configs DROP COLUMN flutabby;
ALTER TABLE configs DROP COLUMN settings_revision;
ALTER TABLE configs DROP COLUMN revision;
