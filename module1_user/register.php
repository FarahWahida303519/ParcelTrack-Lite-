<?php
// Seller account registration

require_once __DIR__ . '/../db/db.php';
$pdo = $GLOBALS['pdo'];

$error = '';
$usernameInput = '';
$fullNameInput = '';
$phoneInput = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $usernameInput = trim((string)($_POST['username'] ?? ''));
    $fullNameInput = trim((string)($_POST['full_name'] ?? ''));
    $phoneInput    = trim((string)($_POST['phone'] ?? ''));
    $password      = (string)($_POST['password'] ?? '');
    $confirm       = (string)($_POST['confirm_password'] ?? '');

    try {
        // Verify CSRF token
        verify_csrf($_POST['csrf_token'] ?? null);

        // Validate user input
        $username = validateUsername($usernameInput);
        $fullName = validateFullName($fullNameInput);
        $phone    = validatePhone($phoneInput);

        // Validate password requirements
        validatePasswordPolicy($password, $username);
        if ($password !== $confirm) {
            throw new InvalidArgumentException('Passwords do not match. Please re-type carefully.');
        }

        // Check duplicate username using parameterised query
        $checkStmt = $pdo->prepare('SELECT id FROM users WHERE username = :username LIMIT 1');
        $checkStmt->execute([':username' => $username]);
        if ($checkStmt->fetch()) {
            throw new InvalidArgumentException('Username is already taken. Please choose another.');
        }

        // Hash password using Argon2id
        $passwordHash = password_hash($password, PASSWORD_ARGON2ID);

        // Begin database transaction
        $pdo->beginTransaction();

        // Assign seller role by default
        $insertStmt = $pdo->prepare(
            "INSERT INTO users (username, password, full_name, role, phone, status)
             VALUES (:username, :password, :full_name, 'seller', :phone, 'active')"
        );
        $insertStmt->execute([
            ':username'  => $username,
            ':password'  => $passwordHash,
            ':full_name' => $fullName,
            ':phone'     => $phone,
        ]);

        $newUserId = (int)$pdo->lastInsertId();
        $pdo->commit();

        // Log seller registration
        logAuditEvent($pdo, 'seller.registered', $newUserId, $username, 'New seller account self-registered');

        header('Location: login.php?registered=1');
        exit;
    } catch (InvalidArgumentException | RuntimeException $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        $error = $e->getMessage();
    } catch (PDOException $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        // Handle database errors
        error_log('[ParcelTrack Register DB Error] ' . $e->getMessage());
        if ($e->getCode() === '23000') {
            $error = 'Username is already taken. Please choose another.';
        } else {
            http_response_code(500);
            $error = 'Registration could not be completed due to a system error. Please try again.';
        }
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('[ParcelTrack Register Unexpected Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'An unexpected error occurred. Please try again.';
    }
}

include __DIR__ . '/../header.php';
?>

<div style="max-width: 500px; margin: 2rem auto;">
    <div class="card">
        <h2 class="card-title" style="text-align: center;">Seller Self-Registration</h2>

        <?php if ($error !== ''): ?>
        <div class="alert alert-danger"><?php echo e($error); ?></div>
        <?php endif; ?>

        <form action="register.php" method="POST" autocomplete="off">
            <input type="hidden" name="csrf_token" value="<?php echo e(csrf_token()); ?>">

            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" class="form-control" placeholder="Enter Your Username"
                    minlength="3" maxlength="50" value="<?php echo e($usernameInput); ?>" required>
                <small style="color: var(--text-muted); font-size: 0.8rem;">3–50 characters (letters, numbers, dot,
                    underscore, hyphen).</small>
            </div>

            <div class="form-group">
                <label for="full_name">Store / Business Name</label>
                <input type="text" id="full_name" name="full_name" class="form-control"
                    placeholder="Enter Store or Business Name" minlength="2" maxlength="100"
                    value="<?php echo e($fullNameInput); ?>" required>
            </div>

            <div class="form-group">
                <label for="phone">Contact Phone</label>
                <input type="text" id="phone" name="phone" class="form-control" placeholder="e.g. 017-8899001"
                    minlength="9" maxlength="20" value="<?php echo e($phoneInput); ?>" required>
                <small style="color: var(--text-muted); font-size: 0.8rem;">Valid phone format (9–15 digits, e.g. 017-8899001 or +6012-3456789).</small>
            </div>

            <div class="form-group">
                <label for="password">Password (Min. 10 characters)</label>
                <input type="password" id="password" name="password" class="form-control"
                    placeholder="At least 10 chars with letters & numbers/symbols" minlength="10" maxlength="128"
                    required>
            </div>

            <div class="form-group">
                <label for="confirm_password">Confirm Password</label>
                <input type="password" id="confirm_password" name="confirm_password" class="form-control"
                    placeholder="Re-type password" minlength="10" maxlength="128" required>
            </div>

            <button type="submit" class="btn btn-primary" style="width: 100%;">Create Seller Account</button>
        </form>

        <div style="text-align: center; margin-top: 1.2rem; font-size: 0.9rem;">
            <p>Already have an account? <a href="login.php">Log in</a></p>
        </div>
    </div>
</div>

<?php include __DIR__ . '/../footer.php'; ?>