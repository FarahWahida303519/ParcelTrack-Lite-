<?php
/**
 * module1_user/login.php
 * Module 1: Secure User Authentication
 *
 * Security Controls Applied (Item 2a & 2b):
 * - A05:2025 Injection: PDO prepared statements (parameterised queries) prevent SQL injection.
 * - A04:2025 Cryptographic Failures: password_verify() checks Argon2id/bcrypt password hashes.
 * - A06/A07:2025 Brute-Force Protection: Rate limits to 5 failed attempts per 5 mins (HTTP 429).
 * - A07:2025 Session Fixation Prevention: session_regenerate_id(true) on successful login.
 * - A07:2025 Anti-Enumeration: Single generic error message for invalid user or password.
 * - A01:2025 CSRF & Access Control: CSRF token verified; disabled accounts (Policy P1) rejected.
 * - A09:2025 / Policy P5: Successful and failed logins logged without passwords.
 * - A10:2025 / Criterion 2c: Exceptions caught safely; generic messages shown, details logged privately.
 */

require_once __DIR__ . '/../db.php';
$pdo = $GLOBALS['pdo'];

$error = '';
$usernameInput = '';

// Map safe redirect notice codes (strict allow-list; never echo raw GET text)
if (isset($_GET['error'])) {
    $errorMap = [
        'auth_required'    => 'Please log in to continue.',
        'admin_required'   => 'Access Restricted: Please log in with an Admin account.',
        'rider_required'   => 'Access Restricted: Please log in with a Rider account.',
        'seller_required'  => 'Access Restricted: Please log in with a Seller account.',
        'account_disabled' => 'Your account has been disabled. Please contact the administrator.',
        'logout_invalid'   => 'Invalid logout request. Please use the Logout button.',
    ];
    $code = (string)$_GET['error'];
    if (isset($errorMap[$code])) {
        $error = $errorMap[$code];
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $ip = getClientIp();
    $usernameInput = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    try {
        // Exception Handler 1: Verify CSRF token (A01:2025)
        verify_csrf($_POST['csrf_token'] ?? null);

        // Exception Handler 2: Input presence & length bounds check (prevents overlong payloads)
        if ($usernameInput === '' || $password === '') {
            throw new InvalidArgumentException('Please enter both username and password.');
        }
        if (strlen($usernameInput) > 50 || strlen($password) > 128) {
            throw new InvalidArgumentException('Invalid username or password.');
        }

        // Exception Handler 3: Brute-force rate limit / lockout check (A06/A07:2025)
        if (isLoginRateLimited($pdo, $usernameInput, $ip)) {
            logAuditEvent($pdo, 'login.locked_out', null, $usernameInput, 'Login blocked due to repeated failed attempts');
            http_response_code(429);
            throw new RuntimeException('Too many failed login attempts. Please wait ' . MODULE1_LOGIN_LOCKOUT_MINUTES . ' minutes before trying again.');
        }

        // Control 1: Parameterised query using PDO prepared statement (A05:2025)
        $stmt = $pdo->prepare(
            'SELECT id, username, password, full_name, role, status
             FROM users
             WHERE username = :username
             LIMIT 1'
        );
        $stmt->execute([':username' => $usernameInput]);
        $user = $stmt->fetch();

        // Control 2: Constant-time password hash verification (A04:2025)
        if (!$user || !password_verify($password, (string)$user['password'])) {
            recordFailedLogin($pdo, $usernameInput, $ip);
            // Control 6 & Policy P5: Log failed login WITHOUT password
            logAuditEvent($pdo, 'login.failed', null, $usernameInput, 'Invalid login attempt');
            http_response_code(401);
            // Generic error prevents username enumeration (Slide 79)
            throw new RuntimeException('Invalid username or password.');
        }

        // Control 5 & Policy P1: Reject disabled accounts (e.g., former riders)
        if ($user['status'] !== 'active') {
            logAuditEvent($pdo, 'login.disabled_denied', (int)$user['id'], $user['username'], 'Disabled account login blocked');
            http_response_code(403);
            throw new RuntimeException('Your account is disabled. Please contact an administrator.');
        }

        // Upgrade legacy/cost hashes transparently if needed
        if (password_needs_rehash((string)$user['password'], PASSWORD_ARGON2ID)) {
            $newHash = password_hash($password, PASSWORD_ARGON2ID);
            $rehashStmt = $pdo->prepare('UPDATE users SET password = :hash WHERE id = :id');
            $rehashStmt->execute([':hash' => $newHash, ':id' => (int)$user['id']]);
        }

        // Clear rate-limit history after valid authentication
        clearFailedLogins($pdo, $usernameInput, $ip);

        // Control 4: Regenerate session ID to prevent Session Fixation (A07:2025)
        session_regenerate_id(true);
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        $_SESSION['user_id']    = (int)$user['id'];
        $_SESSION['username']   = $user['username'];
        $_SESSION['full_name']  = $user['full_name'];
        $_SESSION['role']       = $user['role'];

        // Control 6 & Policy P5: Log successful authentication without sensitive secrets
        logAuditEvent($pdo, 'login.success', (int)$user['id'], $user['username'], 'User logged in with role: ' . $user['role']);

        // Role-based server redirect
        if ($user['role'] === 'seller') {
            header('Location: ../module2_parcel/my_parcels.php');
        } elseif ($user['role'] === 'rider') {
            header('Location: ../module3_delivery/rider_parcels.php');
        } elseif ($user['role'] === 'admin') {
            header('Location: ../module3_delivery/admin_dashboard.php');
        } else {
            header('Location: ../index.php');
        }
        exit;
    } catch (InvalidArgumentException | RuntimeException $e) {
        // Safe controlled validation/auth exceptions
        $error = $e->getMessage();
    } catch (PDOException $e) {
        // Exception Handler 4: Database failure — log privately, show generic message (A10:2025)
        error_log('[ParcelTrack Login DB Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'Unable to process login right now. Please try again later.';
    } catch (Throwable $e) {
        // Exception Handler 5: Catch-all safety net (A10:2025)
        error_log('[ParcelTrack Login Unexpected Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'An unexpected error occurred. Please try again.';
    }
}

include __DIR__ . '/../header.php';
?>

<div style="max-width: 450px; margin: 2rem auto;">
    <div class="card">
        <h2 class="card-title" style="text-align: center;">User Login</h2>

        <?php if ($error !== ''): ?>
            <!-- Escaped with e() to prevent XSS (A05:2025) -->
            <div class="alert alert-danger"><?php echo e($error); ?></div>
        <?php endif; ?>

        <?php if (isset($_GET['registered']) && $_GET['registered'] === '1'): ?>
            <div class="alert alert-success">Registration successful! You can now log in.</div>
        <?php endif; ?>

        <?php if (isset($_GET['logged_out']) && $_GET['logged_out'] === '1'): ?>
            <div class="alert alert-info">You have been securely logged out.</div>
        <?php endif; ?>

        <form action="login.php" method="POST" autocomplete="off">
            <!-- CSRF token protects login against cross-site login forging (A01:2025) -->
            <input type="hidden" name="csrf_token" value="<?php echo e(csrf_token()); ?>">

            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" class="form-control"
                       placeholder="Enter username" maxlength="50"
                       value="<?php echo e($usernameInput); ?>" required>
            </div>

            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" class="form-control"
                       placeholder="Enter password" maxlength="128" required>
            </div>

            <button type="submit" class="btn btn-primary" style="width: 100%;">Login</button>
        </form>

        <div style="text-align: center; margin-top: 1.2rem; font-size: 0.9rem;">
            <p>Are you an online seller? <a href="register.php">Register here</a></p>
        </div>
    </div>
</div>

<?php include __DIR__ . '/../footer.php'; ?>
