<?php
// Secure user logout

require_once __DIR__ . '/../db/db.php';
$pdo = $GLOBALS['pdo'];

try {
    // A01: POST Request Enforcement
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        header('Location: login.php?error=logout_invalid');
        exit;
    }
    
    // A01: CSRF Protection
    verify_csrf($_POST['csrf_token'] ?? null);

    // Item 2b - Policy P5: Logout Logging
    if (!empty($_SESSION['user_id'])) {
        logAuditEvent(
            $pdo,
            'logout',
            (int)$_SESSION['user_id'],
            (string)($_SESSION['username'] ?? ''),
            'User logged out cleanly'
        );
    }

    // A07: Clear Session Variables
    $_SESSION = [];

    // A07: Expire Session Cookie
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

    // Item 2a - A07: Session Termination
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_destroy();
    }

    header('Location: login.php?logged_out=1');
    exit;
} catch (Throwable $e) {
    // Item 2c - A10: Exception Handling
    error_log('[ParcelTrack Logout Error] ' . $e->getMessage());
    header('Location: login.php?error=logout_invalid');
    exit;
}
