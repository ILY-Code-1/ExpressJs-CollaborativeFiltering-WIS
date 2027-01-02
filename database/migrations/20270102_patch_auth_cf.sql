-- Patch skema idempoten untuk menyelaraskan drift pada cleaning_checklist
-- Target: cf_recommendations, users, refresh_tokens

SET @db := DATABASE();

-- 1. cf_recommendations: tambah priority_label & last_run_at jika belum ada
SET @sql := IF(
  (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
   WHERE TABLE_SCHEMA = @db AND TABLE_NAME = 'cf_recommendations' AND COLUMN_NAME = 'priority_label') = 0,
  'ALTER TABLE cf_recommendations ADD COLUMN priority_label VARCHAR(40) NULL AFTER problem_score',
  'SELECT 1'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql := IF(
  (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
   WHERE TABLE_SCHEMA = @db AND TABLE_NAME = 'cf_recommendations' AND COLUMN_NAME = 'last_run_at') = 0,
  'ALTER TABLE cf_recommendations ADD COLUMN last_run_at DATETIME NULL AFTER priority_label',
  'SELECT 1'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- 2. users: tambah username, pin_hash, pin_status jika belum ada
SET @sql := IF(
  (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
   WHERE TABLE_SCHEMA = @db AND TABLE_NAME = 'users' AND COLUMN_NAME = 'username') = 0,
  'ALTER TABLE users ADD COLUMN username VARCHAR(80) NULL UNIQUE',
  'SELECT 1'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql := IF(
  (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
   WHERE TABLE_SCHEMA = @db AND TABLE_NAME = 'users' AND COLUMN_NAME = 'pin_hash') = 0,
  'ALTER TABLE users ADD COLUMN pin_hash VARCHAR(255) NULL',
  'SELECT 1'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql := IF(
  (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
   WHERE TABLE_SCHEMA = @db AND TABLE_NAME = 'users' AND COLUMN_NAME = 'pin_status') = 0,
  "ALTER TABLE users ADD COLUMN pin_status ENUM('active','reset_required','disabled') NOT NULL DEFAULT 'active'",
  'SELECT 1'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- 3. refresh_tokens: tambah area_id, login_source, dan index idx_rt_area_id jika belum ada
SET @sql := IF(
  (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
   WHERE TABLE_SCHEMA = @db AND TABLE_NAME = 'refresh_tokens' AND COLUMN_NAME = 'area_id') = 0,
  'ALTER TABLE refresh_tokens ADD COLUMN area_id BIGINT UNSIGNED NULL AFTER user_id',
  'SELECT 1'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql := IF(
  (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
   WHERE TABLE_SCHEMA = @db AND TABLE_NAME = 'refresh_tokens' AND COLUMN_NAME = 'login_source') = 0,
  "ALTER TABLE refresh_tokens ADD COLUMN login_source ENUM('portal','qr_area') NOT NULL DEFAULT 'portal' AFTER area_id",
  'SELECT 1'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql := IF(
  (SELECT COUNT(*) FROM INFORMATION_SCHEMA.STATISTICS
   WHERE TABLE_SCHEMA = @db AND TABLE_NAME = 'refresh_tokens' AND INDEX_NAME = 'idx_rt_area_id') = 0,
  'CREATE INDEX idx_rt_area_id ON refresh_tokens (area_id)',
  'SELECT 1'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;