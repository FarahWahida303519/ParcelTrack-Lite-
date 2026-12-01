<?php
/**
 * module1_user/logout.php
 * Module 1: Secure Session Termination
 *
 * Security Controls Applied:
 * - A01:2025 CSRF Protection: Enforces POST + CSRF token so attackers cannot force logout via <img>/GET links.
 * - A07:2025 Session Lifecycle: Clears session array, expires session cookie, and destroys server session.
 * - A09:2025 / Policy P5: Logs logout event safely.
 * - A10:2025 Fail Closed: Handles unexpected errors safely without leaving stale session data.
 */

require_once __DIR__ . '/../db.php';
$pdo = $GLOBALS['pdo'];

try {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        header('Location: login.php?error=logout_invalid');
        exit;
    }

    verify_csrf($_POST['csrf_token'] ?? null);

    if (!empty($_SESSION['user_id'])) {
        logAuditEvent(
            $pdo,
            'logout',
            (int)$_SESSION['user_id'],
            (string)($_SESSION['username'] ?? ''),
            'User logged out cleanly'
        );
    }

    // Clear all session variables
    $_SESSION = [];

    // Expire the session cookie in the browser
    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'],
            $params['secure'],
            $params['httponly']
        );
    }

    // Destroy server-side session storage
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_destroy();
    }

    header('Location: login.php?logged_out=1');
    exit;
} catch (Throwable $e) {
    error_log('[ParcelTrack Logout Error] ' . $e->getMessage());
    header('Location: login.php?error=logout_invalid');
    exit;
}
