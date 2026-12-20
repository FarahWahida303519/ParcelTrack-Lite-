<?php
// ============================================================================
// SECTION A: Shared Session Security, Error Handling, Headers, XSS and CSRF
// ============================================================================

if (session_status() === PHP_SESSION_NONE && !headers_sent()) {
    // Configure secure session cookies
    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'domain'   => '',
        'secure'   => $isHttps, 
        'httponly' => true,     
        'samesite' => 'Lax',    
    ]);
    session_start();
}

// Configure global exception handling
function registerGlobalExceptionHandler(): void
{
    ini_set('display_errors', '0');
    ini_set('display_startup_errors', '0');
    ini_set('log_errors', '1');
    ini_set('expose_php', '0');

    set_exception_handler(function (Throwable $e): void {
        // Log error details on the server
        error_log('[ParcelTrack Uncaught Exception] ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());

        if (!headers_sent()) {
            http_response_code(500);
            header('Content-Type: text/html; charset=UTF-8');
        }

        // Display a generic error message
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

// Set HTTP security headers
function sendSecurityHeaders(): void
{
    if (headers_sent()) {
        return;
    }
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    // Restrict script execution using CSP
    header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none';");
}

// Encode HTML output to prevent XSS
function e(?string $value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
}

// Generate or retrieve CSRF token
function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

// Verify submitted CSRF token
function verify_csrf(?string $submittedToken): void
{
    $sessionToken = $_SESSION['csrf_token'] ?? '';
    if ($sessionToken === '' || !is_string($submittedToken) || !hash_equals($sessionToken, $submittedToken)) {
        throw new RuntimeException('Security validation failed (invalid CSRF token). Please refresh the page and try again.');
    }
}

// ============================================================================
// SECTION B: Shared Access Control and Audit Logging
// Used by Module 1, Module 2 and Module 3
// ============================================================================

// Retrieve client IP address
function getClientIp(): string
{
    return substr((string)($_SERVER['REMOTE_ADDR'] ?? 'unknown'), 0, 45);
}

// Record security audit events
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
        // Handle audit logging errors
        error_log('[ParcelTrack Audit Log Error] ' . $e->getMessage());
    }
}

// Verify that the user account is still active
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
        // Update session role from database
        $_SESSION['role'] = $user['role'];
        return true;
    } catch (Throwable $e) {
        error_log('[ParcelTrack Session Check Error] ' . $e->getMessage());
        return false;
    }
}

// Require an authenticated user
function requireLogin(PDO $pdo, string $loginUrl = 'login.php'): void
{
    if (!ensureActiveSession($pdo)) {
        header('Location: ' . $loginUrl . '?error=auth_required');
        exit;
    }
}

// Restrict access based on user role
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
// SECTION C: Module 1 - Login and User Management
// Owner: Member 1
// ============================================================================

// Login lockout duration in minutes
if (!defined('MODULE1_LOGIN_LOCKOUT_MINUTES')) {
    define('MODULE1_LOGIN_LOCKOUT_MINUTES', 5);
}

// Check login rate limit (5 attempts in 5 minutes)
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

// Record failed login attempt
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

// Clear failed login attempts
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

// Input validation functions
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

// Validate phone number format
function validatePhone(string $phone): string
{
    $phone = trim($phone);

    // Allow optional leading + and digits/spaces/hyphens only
    if (!preg_match('/^\+?[0-9][0-9\-\s]{7,18}$/', $phone)) {
        throw new InvalidArgumentException('Invalid phone number format. Use 9–15 digits (e.g. 017-8899001 or +6012-3456789).');
    }

    // Count phone number digits
    $digitsOnly = preg_replace('/\D/', '', $phone);
    $digitCount = strlen((string)$digitsOnly);
    if ($digitCount < 9 || $digitCount > 15) {
        throw new InvalidArgumentException('Phone number must contain between 9 and 15 digits.');
    }

    return $phone;
}

// Validate password requirements
function validatePasswordPolicy(string $password, string $username = ''): void
{
    if (strlen($password) < 10 || strlen($password) > 128) {
        throw new InvalidArgumentException('Password must be between 10 and 128 characters long.');
    }
    if (!preg_match('/[A-Za-z]/', $password) || !preg_match('/[0-9\W_]/', $password)) {
        throw new InvalidArgumentException('Password must include letters and at least one number or special character.');
    }
    if ($username !== '' && stripos($password, $username) !== false) {
        throw new InvalidArgumentException('Password must not contain your username.');
    }
}