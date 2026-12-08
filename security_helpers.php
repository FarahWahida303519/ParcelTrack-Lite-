<?php
/**
 * security_helpers.php
 * Shared Security Controls for ParcelTrack Lite (OWASP Top 10:2025 & STTCK3033 Policies)
 *
 * MODULE OWNERSHIP GUIDE (so each member knows what is theirs vs shared):
 * - [SHARED CORE]: Session security, global exception handler, security headers, e(), CSRF,
 *                  requireLogin(), requireRole(), logAuditEvent() -> Shared by M1, M2, M3.
 * - [MODULE 1 ONLY]: Login brute-force rate limiting & user/password validators (Member 1).
 */

// ============================================================================
// SECTION A: [SHARED CORE] Session Hardening, Error Handling, Headers, XSS & CSRF
// ============================================================================

if (session_status() === PHP_SESSION_NONE && !headers_sent()) {
    // Hardened session cookie flags (A02:2025 Security Misconfiguration)
    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'domain'   => '',
        'secure'   => $isHttps, // True on HTTPS; works on local XAMPP HTTP
        'httponly' => true,     // Blocks JavaScript document.cookie theft (XSS protection)
        'samesite' => 'Lax',    // Mitigates CSRF on cross-site requests
    ]);
    session_start();
}

/**
 * A02:2025 & A10:2025 — Hide PHP errors from users and fail closed on uncaught Throwables.
 */
function registerGlobalExceptionHandler(): void
{
    ini_set('display_errors', '0');
    ini_set('display_startup_errors', '0');
    ini_set('log_errors', '1');
    ini_set('expose_php', '0');

    set_exception_handler(function (Throwable $e): void {
        // Log full technical details privately on the server only (A09/A10)
        error_log('[ParcelTrack Uncaught Exception] ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());

        if (!headers_sent()) {
            http_response_code(500);
            header('Content-Type: text/html; charset=UTF-8');
        }

        // Fail closed with a generic message; never expose SQL errors or stack traces
        echo "<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'><title>System Error</title></head>"
           . "<body style='font-family:Segoe UI,sans-serif;background:#f1f5f9;padding:3rem;'>"
           . "<div style='max-width:520px;margin:0 auto;background:#fff;padding:2rem;border-radius:8px;border:1px solid #fecaca;'>"
           . "<h2 style='color:#991b1b;margin-top:0;'>Something Went Wrong</h2>"
           . "<p style='color:#334155;'>We could not complete your request due to an unexpected error. Please try again later.</p>"
           . "<a href='javascript:history.back()' style='color:#1e3a8a;'>Go Back</a>"
           . "</div></body></html>";
        exit;
    });
}

/**
 * A02:2025 & A05:2025 — Send defensive HTTP security headers before HTML output.
 */
function sendSecurityHeaders(): void
{
    if (headers_sent()) {
        return;
    }
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    // Blocks inline <script> execution (second layer of defense against XSS)
    header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none';");
}

/**
 * A05:2025 — Output encoding helper against Stored & Reflected XSS.
 */
function e(?string $value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
}

/**
 * Generate or return the session CSRF token (A01:2025).
 */
function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

/**
 * Verify submitted CSRF token in constant time; throws RuntimeException on failure.
 */
function verify_csrf(?string $submittedToken): void
{
    $sessionToken = $_SESSION['csrf_token'] ?? '';
    if ($sessionToken === '' || !is_string($submittedToken) || !hash_equals($sessionToken, $submittedToken)) {
        throw new RuntimeException('Security validation failed (invalid CSRF token). Please refresh the page and try again.');
    }
}

// ============================================================================
// SECTION B: [SHARED CORE] Access Control & Security Audit Logging
// Used by: Module 1, Module 2, Module 3
// ============================================================================

/**
 * [SHARED CORE] Return client IP address safely for rate limiting and audit logs.
 */
function getClientIp(): string
{
    return substr((string)($_SERVER['REMOTE_ADDR'] ?? 'unknown'), 0, 45);
}

/**
 * A09:2025 & Policy P5 — Log security events without passwords, tokens, or full PII.
 */
function logAuditEvent(PDO $pdo, string $eventType, ?int $actorUserId, ?string $targetInfo, string $details): void
{
    try {
        $stmt = $pdo->prepare(
            'INSERT INTO audit_logs (event_type, actor_user_id, target_info, ip_address, details)
             VALUES (:event_type, :actor_user_id, :target_info, :ip_address, :details)'
        );
        $stmt->execute([
            ':event_type'    => substr($eventType, 0, 60),
            ':actor_user_id' => $actorUserId,
            ':target_info'   => $targetInfo !== null ? substr($targetInfo, 0, 120) : null,
            ':ip_address'    => getClientIp(),
            ':details'       => substr($details, 0, 255),
        ]);
    } catch (Throwable $e) {
        // Never crash main flow or expose DB details if audit logging fails; record in server log
        error_log('[ParcelTrack Audit Log Error] ' . $e->getMessage());
    }
}

/**
 * A01:2025 & Policy P1 — Verify active session user still exists and is active in DB.
 * Immediately locks out disabled riders even if they already held a session.
 */
function ensureActiveSession(PDO $pdo): bool
{
    if (empty($_SESSION['user_id'])) {
        return false;
    }
    try {
        $stmt = $pdo->prepare('SELECT id, role, status FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => (int)$_SESSION['user_id']]);
        $user = $stmt->fetch();

        if (!$user || $user['status'] !== 'active') {
            $_SESSION = [];
            if (session_status() === PHP_SESSION_ACTIVE) {
                session_destroy();
            }
            return false;
        }
        // Keep session role synced with authoritative DB value
        $_SESSION['role'] = $user['role'];
        return true;
    } catch (Throwable $e) {
        error_log('[ParcelTrack Session Check Error] ' . $e->getMessage());
        return false;
    }
}

/**
 * A01:2025 — Require authenticated active user; redirect cleanly to login if unauthenticated.
 */
function requireLogin(PDO $pdo, string $loginUrl = 'login.php'): void
{
    if (!ensureActiveSession($pdo)) {
        header('Location: ' . $loginUrl . '?error=auth_required');
        exit;
    }
}

/**
 * A01:2025 — Server-side role enforcement (never rely on hidden UI links).
 * Sends HTTP 403 Forbidden and logs unauthorized attempts.
 */
function requireRole(PDO $pdo, string $loginUrl, string ...$allowedRoles): void
{
    if (empty($_SESSION['user_id'])) {
        header('Location: ' . $loginUrl . '?error=auth_required');
        exit;
    }

    if (!ensureActiveSession($pdo)) {
        header('Location: ' . $loginUrl . '?error=account_disabled');
        exit;
    }

    $currentRole = (string)($_SESSION['role'] ?? '');
    if (!in_array($currentRole, $allowedRoles, true)) {
        logAuditEvent(
            $pdo,
            'access.denied',
            (int)$_SESSION['user_id'],
            basename((string)($_SERVER['PHP_SELF'] ?? 'unknown')),
            'Unauthorized role attempt by role: ' . $currentRole
        );

        http_response_code(403);
        $basePath = (strpos((string)($_SERVER['PHP_SELF'] ?? ''), 'module') !== false) ? '../' : './';
        include __DIR__ . '/header.php';
        echo "<div class='card' style='max-width:560px;margin:2rem auto;'>"
           . "<div class='alert alert-danger' style='margin-bottom:1rem;'>"
           . "<strong>403 Forbidden – Access Denied:</strong> You do not have permission to access this resource."
           . "</div>"
           . "<a href='" . e($basePath) . "index.php' class='btn btn-secondary btn-sm'>Return to Home</a>"
           . "</div>";
        include __DIR__ . '/footer.php';
        exit;
    }
}

// ============================================================================
// SECTION C: [MODULE 1 ONLY - Login & User Management]
// Owner: Member 1 (module1_user/*)
// Functions: Brute-force lockout, Username/Name/Phone/Password Policy P2 checks
// Note for Module 2: validatePhone() can also be reused by Module 2 if desired,
//                    or Module 2 will have its own dedicated validators in Section D.
// ============================================================================

/**
 * [MODULE 1] Brute-force login lockout window in minutes (single source of truth).
 */
if (!defined('MODULE1_LOGIN_LOCKOUT_MINUTES')) {
    define('MODULE1_LOGIN_LOCKOUT_MINUTES', 5);
}

/**
 * [MODULE 1] A06/A07:2025 — Check brute-force login lockout (max 5 failures per 5 minutes).
 */
function isLoginRateLimited(PDO $pdo, string $username, string $ipAddress): bool
{
    $lockoutMinutes = (int)MODULE1_LOGIN_LOCKOUT_MINUTES;
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) FROM login_attempts
         WHERE (username = :username OR ip_address = :ip_address)
           AND attempted_at > (NOW() - INTERVAL ' . $lockoutMinutes . ' MINUTE)'
    );
    $stmt->execute([
        ':username'   => $username,
        ':ip_address' => $ipAddress,
    ]);
    return ((int)$stmt->fetchColumn()) >= 5;
}

/**
 * [MODULE 1] Record a failed login attempt for brute-force tracking.
 */
function recordFailedLogin(PDO $pdo, string $username, string $ipAddress): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO login_attempts (username, ip_address) VALUES (:username, :ip_address)'
    );
    $stmt->execute([
        ':username'   => substr($username, 0, 50),
        ':ip_address' => substr($ipAddress, 0, 45),
    ]);
}

/**
 * [MODULE 1] Reset failed login counter after successful authentication.
 */
function clearFailedLogins(PDO $pdo, string $username, string $ipAddress): void
{
    $stmt = $pdo->prepare(
        'DELETE FROM login_attempts WHERE username = :username OR ip_address = :ip_address'
    );
    $stmt->execute([
        ':username'   => $username,
        ':ip_address' => $ipAddress,
    ]);
}

/**
 * [MODULE 1] Input Validation Helpers (Policy P2 & A05/A10 protection against malformed/overlong input)
 */
function validateUsername(string $username): string
{
    $username = trim($username);
    if ($username === '' || strlen($username) < 3 || strlen($username) > 50) {
        throw new InvalidArgumentException('Username must be between 3 and 50 characters.');
    }
    if (!preg_match('/^[a-zA-Z0-9_.-]+$/', $username)) {
        throw new InvalidArgumentException('Username may only contain letters, numbers, dots, underscores, and hyphens.');
    }
    return $username;
}

function validateFullName(string $fullName): string
{
    $fullName = trim($fullName);
    $len = function_exists('mb_strlen') ? mb_strlen($fullName, 'UTF-8') : strlen($fullName);
    if ($fullName === '' || $len < 2 || $len > 100) {
        throw new InvalidArgumentException('Full name / store name must be between 2 and 100 characters.');
    }
    return $fullName;
}

/**
 * [SHARED / MODULE 1] Server-Side Validation: Contact Phone Number
 *
 * Uses the same rule as validateRecipientPhone():
 * - Trims whitespace and allows optional leading + with digits/spaces/hyphens only (/^\+?[0-9][0-9\-\s]{7,18}$/).
 * - Requires 9–15 total digits (accepts Malaysian formats like 017-8899001, 0123456789, +6012-3456789).
 * - Rejects letters, symbols, and invalid digit counts with a clear InvalidArgumentException.
 */
function validatePhone(string $phone): string
{
    $phone = trim($phone);

    // Allow optional leading + and digits/spaces/hyphens only
    if (!preg_match('/^\+?[0-9][0-9\-\s]{7,18}$/', $phone)) {
        throw new InvalidArgumentException('Invalid phone number format. Use 9–15 digits (e.g. 017-8899001 or +6012-3456789).');
    }

    // Count actual digits (strip spaces, hyphens, and +) to ensure a realistic phone length
    $digitsOnly = preg_replace('/\D/', '', $phone);
    $digitCount = strlen((string)$digitsOnly);
    if ($digitCount < 9 || $digitCount > 15) {
        throw new InvalidArgumentException('Phone number must contain between 9 and 15 digits.');
    }

    return $phone;
}

/**
 * [MODULE 1] Policy P2 — Passwords must be 10–128 characters and non-trivial.
 */
function validatePasswordPolicy(string $password, string $username = ''): void
{
    if (strlen($password) < 10 || strlen($password) > 128) {
        throw new InvalidArgumentException('Security Policy P2: Password must be between 10 and 128 characters long.');
    }
    if (!preg_match('/[A-Za-z]/', $password) || !preg_match('/[0-9\W_]/', $password)) {
        throw new InvalidArgumentException('Security Policy P2: Password must include letters and at least one number or special character.');
    }
    if ($username !== '' && stripos($password, $username) !== false) {
        throw new InvalidArgumentException('Security Policy P2: Password must not contain your username.');
    }
}