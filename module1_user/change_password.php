<?php
// User password management

require_once __DIR__ . '/../db/db.php';
$pdo = $GLOBALS['pdo'];

// A01: Authentication Check
requireLogin($pdo, 'login.php');

// Item 2b - Policy P1: Account Ownership
$userId = (int)$_SESSION['user_id'];
$username = (string)($_SESSION['username'] ?? '');
$error = '';
$success = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $currentPassword = (string)($_POST['current_password'] ?? '');
    $newPassword     = (string)($_POST['new_password'] ?? '');
    $confirmPassword = (string)($_POST['confirm_password'] ?? '');

    try {
        // A01: CSRF Protection
        verify_csrf($_POST['csrf_token'] ?? null);

        // Validate password input
        if ($currentPassword === '' || $newPassword === '' || $confirmPassword === '') {
            throw new InvalidArgumentException('All password fields are required.');
        }

        // Item 2b - Policy P2: Password Requirements
        validatePasswordPolicy($newPassword, $username);

        if ($newPassword !== $confirmPassword) {
            throw new InvalidArgumentException('New passwords do not match.');
        }

        // Item 2a - A05: SQL Injection Prevention (retrieve current password hash)
        $stmt = $pdo->prepare('SELECT password FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $userId]);
        $user = $stmt->fetch();

        // A07: Current Password Verification
        if (!$user || !password_verify($currentPassword, (string)$user['password'])) {
            logAuditEvent($pdo, 'password.change_failed', $userId, $username, 'Incorrect current password entered');
            throw new RuntimeException('Incorrect current password.');
        }

        // Policy P2: Prevent Current Password Reuse
        if (password_verify($newPassword, (string)$user['password'])) {
            throw new InvalidArgumentException('New password must be different from your current password.');
        }
        
        // Item 2a - A04: Argon2id Password Hashing
        $newHash = password_hash($newPassword, PASSWORD_ARGON2ID);

        $pdo->beginTransaction();
        // A05: SQL Injection Prevention
        $updateStmt = $pdo->prepare('UPDATE users SET password = :password WHERE id = :id');
        $updateStmt->execute([
            ':password' => $newHash,
            ':id'       => $userId,
        ]);
        $pdo->commit();

        // A07: Session Security (regenerate session ID after password change)
        session_regenerate_id(true);
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

        // Item 2b - Policy P5: Audit Logging
        logAuditEvent($pdo, 'password.changed', $userId, $username, 'User updated account password');

        $success = 'Password updated successfully!';
    } catch (PDOException $e) {
        // Item 2c - A10: Database Exception Handling
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('[ParcelTrack Change Password DB Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'Unable to update password right now. Please try again later.';
    } catch (InvalidArgumentException | RuntimeException $e) {
        // Item 2c: Validation and Runtime Error Handling
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        $error = $e->getMessage();
    } catch (Throwable $e) {
        // Item 2c - A10: Unexpected Error Handling
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('[ParcelTrack Change Password Unexpected Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'An unexpected error occurred. Please try again.';
    }
}

include __DIR__ . '/../header.php';
?>

<div style="max-width: 500px; margin: 2rem auto;">
    <div class="card">
        <h2 class="card-title" style="text-align: center;">Change Password</h2>

        <?php if ($error !== ''): ?>
            <!-- A05: XSS Prevention -->
            <div class="alert alert-danger"><?php echo e($error); ?></div>
        <?php endif; ?>

        <?php if ($success !== ''): ?>
            <div class="alert alert-success"><?php echo e($success); ?></div>
        <?php endif; ?>

        <form action="change_password.php" method="POST" autocomplete="off">
            <!-- A01: CSRF Protection -->
            <input type="hidden" name="csrf_token" value="<?php echo e(csrf_token()); ?>">

            <div class="form-group">
                <label for="current_password">Current Password</label>
                <input type="password" id="current_password" name="current_password" class="form-control" maxlength="128" required>
            </div>

            <div class="form-group">
                <label for="new_password">New Password (Policy P2: Min. 10 characters)</label>
                <input type="password" id="new_password" name="new_password" class="form-control"
                       placeholder="At least 10 chars with letters & numbers/symbols"
                       minlength="10" maxlength="128" required>
            </div>

            <div class="form-group">
                <label for="confirm_password">Confirm New Password</label>
                <input type="password" id="confirm_password" name="confirm_password" class="form-control"
                       minlength="10" maxlength="128" required>
            </div>

            <button type="submit" class="btn btn-primary" style="width: 100%;">Update Password</button>
        </form>
    </div>
</div>

<?php include __DIR__ . '/../footer.php'; ?>
