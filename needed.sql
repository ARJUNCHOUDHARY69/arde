USE ardesecurity;
SHOW COLUMNS FROM users LIKE 'DCODE';


ALTER TABLE users
ADD COLUMN DCODE INT DEFAULT NULL
COMMENT 'Employee seniority/designation code. Used by Keycloak SPI for designation role auto-assignment. Higher = more senior.';




CREATE USER IF NOT EXISTS 'keycloak_ro'@'localhost' IDENTIFIED BY 'Kc@ArDe2026!';
CREATE USER IF NOT EXISTS 'keycloak_ro'@'127.0.0.1' IDENTIFIED BY 'Kc@ArDe2026!';
GRANT SELECT, INSERT, UPDATE, DELETE ON ardesecurity.* TO 'keycloak_ro'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON ardesecurity.* TO 'keycloak_ro'@'127.0.0.1';
FLUSH PRIVILEGES;



SET SQL_SAFE_UPDATES = 0;

UPDATE users
SET PASSWORD = LOWER (SHA1 (PASSWORD) )
WHERE PASSWORD IS NOT NULL
AND LENGTH(PASSWORD) != 40;
SET SQL_SAFE_UPDATES = 1;
