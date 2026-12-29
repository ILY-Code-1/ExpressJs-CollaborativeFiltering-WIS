CREATE DATABASE IF NOT EXISTS cleaning_checklist
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE cleaning_checklist;

-- 0. Tabel inti auth & rekomendasi (wajib ada sebelum FK cleaner_plottings / refresh_tokens)
CREATE TABLE IF NOT EXISTS users (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  email VARCHAR(150) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('admin', 'supervisor', 'cleaner') NOT NULL DEFAULT 'cleaner',
  is_active TINYINT(1) NOT NULL DEFAULT 1,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS refresh_tokens (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NOT NULL,
  token_hash CHAR(64) NOT NULL,
  expires_at DATETIME NOT NULL,
  revoked_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_rt_user (user_id),
  CONSTRAINT fk_refresh_tokens_user
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 1. Kategori area
CREATE TABLE IF NOT EXISTS area_categories (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(100) NOT NULL UNIQUE,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 2. Area
CREATE TABLE IF NOT EXISTS area (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  code VARCHAR(40) NOT NULL UNIQUE,
  name VARCHAR(120) NOT NULL,
  category_id BIGINT UNSIGNED NOT NULL,
  building VARCHAR(100) NULL,
  floor VARCHAR(50) NULL,
  location_detail VARCHAR(180) NULL,
  area_size_m2 DECIMAL(8,2) NULL,
  operational_hours VARCHAR(60) NULL,
  status ENUM('lengkap', 'perlu_material', 'draft') NOT NULL DEFAULT 'lengkap',
  is_active TINYINT(1) NOT NULL DEFAULT 1,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_area_category (category_id),
  INDEX idx_area_active (is_active),
  CONSTRAINT fk_area_category
    FOREIGN KEY (category_id) REFERENCES area_categories(id)
) ENGINE=InnoDB;

-- 3. Token QR area
CREATE TABLE IF NOT EXISTS area_qr_tokens (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  area_id BIGINT UNSIGNED NOT NULL,
  token_hash CHAR(64) NOT NULL UNIQUE,
  sha256_checksum CHAR(64) NOT NULL,
  status ENUM('active', 'expiring_soon', 'expired', 'inactive') NOT NULL DEFAULT 'active',
  expires_at DATETIME NOT NULL,
  revoked_at DATETIME NULL,
  created_by BIGINT UNSIGNED NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_qr_area_status (area_id, status),
  CONSTRAINT fk_qr_area
    FOREIGN KEY (area_id) REFERENCES area(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 4. Plotting cleaner
CREATE TABLE IF NOT EXISTS cleaner_plottings (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NOT NULL,
  area_id BIGINT UNSIGNED NOT NULL,
  period_month CHAR(7) NOT NULL,
  shift_code VARCHAR(30) NULL,
  shift_hours VARCHAR(40) NULL,
  is_active TINYINT(1) NOT NULL DEFAULT 1,
  created_by BIGINT UNSIGNED NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uq_plotting_area_shift_month (area_id, shift_code, period_month),
  INDEX idx_cp_user_area_month (user_id, area_id, period_month),
  CONSTRAINT fk_cp_user
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_cp_area
    FOREIGN KEY (area_id) REFERENCES area(id)
) ENGINE=InnoDB;

-- 5. Rekomendasi Collaborative Filtering
CREATE TABLE IF NOT EXISTS cf_recommendations (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NOT NULL,
  area_id BIGINT UNSIGNED NOT NULL,
  score DECIMAL(6,4) NOT NULL DEFAULT 0.0000,
  problem_score DECIMAL(6,4) NOT NULL DEFAULT 0.0000,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uq_cf_user_area (user_id, area_id),
  CONSTRAINT fk_cf_user
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_cf_area
    FOREIGN KEY (area_id) REFERENCES area(id) ON DELETE CASCADE
) ENGINE=InnoDB;