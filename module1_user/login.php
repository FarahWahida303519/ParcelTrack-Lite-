<?php
// User authentication

require_once __DIR__ . '/../db.php';
$pdo = $GLOBALS['pdo'];

$error = '';
$usernameInput = '';

// Map redirect error messages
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
        	// Verify CSRF token
        verify_csrf($_POST['csrf_token'] ?? null);

        // Validate login input
        if ($usernameInput === '' || $password === '') {
            throw new InvalidArgumentException('Please enter both username and password.');
        }
        if (strlen($usernameInput) > 50 || strlen($password) > 128) {
            throw new InvalidArgumentException('Invalid username or password.');
        }

        // Check login rate limit
        if (isLoginRateLimited($pdo, $usernameInput, $ip)) {
            logAuditEvent($pdo, 'login.locked_out', null, $usernameInput, 'Login blocked due to repeated failed attempts');
            http_response_code(429);
            throw new RuntimeException('Too many failed login attempts. Please wait ' . MODULE1_LOGIN_LOCKOUT_MINUTES . ' minutes before trying again.');
        }

        // Retrieve user account
        $stmt = $pdo->prepare(
            'SELECT id, username, password, full_name, role, status
             FROM users
             WHERE username = :username
             LIMIT 1'
        );
        $stmt->execute([':username' => $usernameInput]);
        $user = $stmt->fetch();

        // Verify user password
        if (!$user || !password_verify($password, (string)$user['password'])) {
            recordFailedLogin($pdo, $usernameInput, $ip);
            // Log failed login attempt
            logAuditEvent($pdo, 'login.failed', null, $usernameInput, 'Invalid login attempt');
            http_response_code(401);
            // Prevent username enumeration
            throw new RuntimeException('Invalid username or password.');
        }

        	// Reject disabled accounts
        if ($user['status'] !== 'active') {
            logAuditEvent($pdo, 'login.disabled_denied', (int)$user['id'], $user['username'], 'Disabled account login blocked');
            http_response_code(403);
            throw new RuntimeException('Your account is disabled. Please contact an administrator.');
        }

        // Update password hash if needed
        if (password_needs_rehash((string)$user['password'], PASSWORD_ARGON2ID)) {
            $newHash = password_hash($password, PASSWORD_ARGON2ID);
            $rehashStmt = $pdo->prepare('UPDATE users SET password = :hash WHERE id = :id');
            $rehashStmt->execute([':hash' => $newHash, ':id' => (int)$user['id']]);
        }

        // Clear failed login attempts
        clearFailedLogins($pdo, $usernameInput, $ip);

        // Regenerate session ID
        session_regenerate_id(true);
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        $_SESSION['user_id']    = (int)$user['id'];
        $_SESSION['username']   = $user['username'];
        $_SESSION['full_name']  = $user['full_name'];
        $_SESSION['role']       = $user['role'];

        // Log successful login
        logAuditEvent($pdo, 'login.success', (int)$user['id'], $user['username'], 'User logged in with role: ' . $user['role']);

        // Redirect user based on role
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
        // Handle login errors
        $error = $e->getMessage();
    } catch (PDOException $e) {
        // Handle database errors
        error_log('[ParcelTrack Login DB Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'Unable to process login right now. Please try again later.';
    } catch (Throwable $e) {
        // Handle unexpected errors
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
            <!-- Display error message -->
            <div class="alert alert-danger"><?php echo e($error); ?></div>
        <?php endif; ?>

        <?php if (isset($_GET['registered']) && $_GET['registered'] === '1'): ?>
            <div class="alert alert-success">Registration successful! You can now log in.</div>
        <?php endif; ?>

        <?php if (isset($_GET['logged_out']) && $_GET['logged_out'] === '1'): ?>
            <div class="alert alert-info">You have been securely logged out.</div>
        <?php endif; ?>

        <form action="login.php" method="POST" autocomplete="off">
            <!-- CSRF protection -->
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
