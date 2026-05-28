-- =====================================================================
-- SQL Injection Lab — MySQL schema & seed data
-- Apply with:  mysql -u root -p < schema.sql
--
-- Creates a dedicated 'sqli_lab' database, a least-privileged user
-- 'sqli_lab'@'localhost', and minimal seed data to demonstrate
-- credential and API-key exfiltration.
-- =====================================================================

DROP DATABASE IF EXISTS sqli_lab;
CREATE DATABASE sqli_lab CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE sqli_lab;

-- ---------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------
CREATE TABLE users (
  id        INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  username  VARCHAR(64)  NOT NULL UNIQUE,
  password  VARCHAR(128) NOT NULL,        -- plaintext on purpose to dramatise the breach
  email     VARCHAR(128) NOT NULL,
  role      VARCHAR(16)  NOT NULL DEFAULT 'user'
) ENGINE=InnoDB;

CREATE TABLE api_keys (
  id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  owner       VARCHAR(64)  NOT NULL,
  key_value   VARCHAR(128) NOT NULL,
  created_at  DATE         NOT NULL,
  FOREIGN KEY (owner) REFERENCES users(username) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE audit (
  id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  action     VARCHAR(128) NOT NULL,
  actor      VARCHAR(64),
  ts         TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- Seed
-- ---------------------------------------------------------------------
INSERT INTO users (username, password, email, role) VALUES
  ('admin',  'S3cr3t!Admin', 'admin@acme.local',  'admin'),
  ('alice',  'password1',    'alice@acme.local',  'user'),
  ('bob',    'hunter2',      'bob@acme.local',    'user'),
  ('carol',  'qwerty2025',   'carol@acme.local',  'user'),
  ('dmitri', 'Pa$$w0rd99',   'dmitri@acme.local', 'user');

INSERT INTO api_keys (owner, key_value, created_at) VALUES
  ('admin', 'sk_live_AKIA_PROD_9F2C_TOPSECRET',  '2024-11-04'),
  ('alice', 'sk_live_USR_alice_2f81b09c4d',      '2025-02-18'),
  ('bob',   'sk_test_bob_DEV_71ee_3a4f',         '2025-04-22');

INSERT INTO audit (action, actor) VALUES
  ('user.login',  'admin'),
  ('key.rotate',  'admin'),
  ('user.create', 'admin');

-- ---------------------------------------------------------------------
-- Application user — least privilege
--
-- For a real "secure" app we would GRANT only SELECT on the columns
-- the app needs and no DDL at all. For the lab we keep CRUD on the
-- lab DB only so the vulnerable endpoint can be exercised.
-- ---------------------------------------------------------------------
DROP USER IF EXISTS 'sqli_lab'@'localhost';
CREATE USER 'sqli_lab'@'localhost' IDENTIFIED BY 'lab_password_change_me';
GRANT SELECT, INSERT, UPDATE, DELETE ON sqli_lab.* TO 'sqli_lab'@'localhost';
FLUSH PRIVILEGES;

-- Sanity check:
SELECT 'lab ready' AS status,
       (SELECT COUNT(*) FROM users)    AS users,
       (SELECT COUNT(*) FROM api_keys) AS api_keys;
