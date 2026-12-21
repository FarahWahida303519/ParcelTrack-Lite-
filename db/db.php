<?php
/**
 * db/db.php - Hardened Database Connection & Session Initialization
 *
 * Security Controls:
 * - A02/A10:2025: Disables raw error output; logs DB errors privately and fails closed with generic UI message.
 * - A05:2025: Configures PDO with native prepared statements (ATTR_EMULATE_PREPARES => false) and exceptions.
 * - Policy P4: Reads DB settings from environment variables when provided (never leaks secrets in UI).
 */

require_once __DIR__ . '/../security_helpers.php';
registerGlobalExceptionHandler();

mysqli_report(MYSQLI_REPORT_OFF);

$db_host = getenv('PARCELTRACK_DB_HOST') ?: 'localhost';
$db_user = getenv('PARCELTRACK_DB_USER') ?: 'root';
$db_pass = getenv('PARCELTRACK_DB_PASS');
if ($db_pass === false) {
    $db_pass = '';
}
$db_name = getenv('PARCELTRACK_DB_NAME') ?: 'parceltrack_db';

try {
    // Connect via mysqli (kept for shared compatibility with Module 2 & Module 3)
    $conn = @mysqli_connect($db_host, $db_user, $db_pass);
    if (!$conn) {
        throw new RuntimeException('MySQL mysqli connection failed: ' . mysqli_connect_error());
    }

    // Auto-create database from database.sql on fresh local setup
    if (!@mysqli_select_db($conn, $db_name)) {
        if (!mysqli_query($conn, "CREATE DATABASE IF NOT EXISTS `" . mysqli_real_escape_string($conn, $db_name) . "`")) {
            throw new RuntimeException('Failed to create database: ' . mysqli_error($conn));
        }
        mysqli_select_db($conn, $db_name);

        $sql_file = __DIR__ . '/../database.sql';
        if (file_exists($sql_file)) {
            $sql_content = file_get_contents($sql_file);
            if ($sql_content !== false) {
                mysqli_multi_query($conn, $sql_content);
                while (mysqli_more_results($conn) && mysqli_next_result($conn)) {
                    // flush multi-query results
                }
            }
        }
    }

    mysqli_set_charset($conn, 'utf8mb4');
    $GLOBALS['conn'] = $conn;

    // [SHARED CORE] Initialize hardened PDO connection (Slide 30: real prepared statements + exceptions)
    $dsn = "mysql:host={$db_host};dbname={$db_name};charset=utf8mb4";
    $pdo = new PDO($dsn, $db_user, $db_pass, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ]);
    $GLOBALS['pdo'] = $pdo;

    // [MODULE 1 TABLE] Auto-create login_attempts for brute-force lockout (Member 1)
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS `login_attempts` (
            `id` INT AUTO_INCREMENT PRIMARY KEY,
            `username` VARCHAR(50) NOT NULL,
            `ip_address` VARCHAR(45) NOT NULL,
            `attempted_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX `idx_login_user_time` (`username`, `attempted_at`),
            INDEX `idx_login_ip_time` (`ip_address`, `attempted_at`)
        )
    ");

    // [SHARED SECURITY TABLE: MODULE 1 & MODULE 3] Auto-create audit_logs (Policy P5)
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS `audit_logs` (
            `id` INT AUTO_INCREMENT PRIMARY KEY,
            `event_type` VARCHAR(60) NOT NULL,
            `actor_user_id` INT NULL,
            `target_info` VARCHAR(120) NULL,
            `ip_address` VARCHAR(45) NOT NULL,
            `details` VARCHAR(255) NOT NULL,
            `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX `idx_audit_event_time` (`event_type`, `created_at`)
        )
    ");
} catch (Throwable $e) {
    // A10:2025 Fail Closed — Log details privately on server, show only generic message to user
    error_log('[ParcelTrack DB Init Error] ' . $e->getMessage());
    http_response_code(503);
    die("<div style='font-family:Segoe UI, sans-serif; padding:2rem; background:#fee2e2; color:#991b1b; border:1px solid #fecaca; border-radius:8px; max-width:560px; margin:3rem auto;'>
        <h2 style='margin-bottom:0.8rem;'>Service Temporarily Unavailable</h2>
        <p>The system cannot connect to the database right now. Please ensure the database service is running and try again.</p>
    </div>");
}
