<?php
/**
 * module1_user/admin_create_rider.php
 * Module 1: Admin Rider Account Creation & Status Management
 *
 * Security Controls Applied (Item 2a, 2b & 2c):
 * - A01:2025 Broken Access Control: Server-side requireRole($pdo, 'login.php', 'admin') returns 403 for non-admins.
 * - A01:2025 CSRF Protection: All state-changing POST actions verify CSRF token.
 * - A04:2025 Cryptography: Argon2id password hashing; never echoes plaintext password back (Policy P4).
 * - A05:2025 Injection & XSS: PDO prepared statements + e() output encoding + external JS (CSP compliant).
 * - Policy P1: Supports disabling/re-enabling rider accounts when a rider leaves.
 * - Policy P2: Enforces minimum 10-character password with complexity check.
 * - Policy P5: Logs rider creation and status changes without passwords.
 * - A10:2025 / Criterion 2c: Transaction rollback + safe exception handling.
 */

require_once __DIR__ . '/../db.php';
$pdo = $GLOBALS['pdo'];

// Control 5: Server-side Admin role enforcement (403 Forbidden + audit log for non-admins)
requireRole($pdo, 'login.php', 'admin');

$error = '';
$success = '';
$fullNameInput = '';
$usernameInput = '';
$phoneInput = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');
    $adminId = (int)$_SESSION['user_id'];

    try {
        // Exception Handler 1: Verify CSRF token on every POST
        verify_csrf($_POST['csrf_token'] ?? null);

        if ($action === 'create_rider') {
            $fullNameInput = trim((string)($_POST['full_name'] ?? ''));
            $usernameInput = trim((string)($_POST['username'] ?? ''));
            $phoneInput    = trim((string)($_POST['phone'] ?? ''));
            $password      = (string)($_POST['password'] ?? '');
            $confirm       = (string)($_POST['confirm_password'] ?? '');

            // Exception Handler 2: Strict server-side input validation
            $fullName = validateFullName($fullNameInput);
            $username = validateUsername($usernameInput);
            $phone    = validatePhone($phoneInput);

            // Exception Handler 3: Policy P2 minimum 10-character password check
            validatePasswordPolicy($password, $username);
            if ($password !== $confirm) {
                throw new InvalidArgumentException('Passwords do not match. Please re-type carefully.');
            }

            // Check duplicate username using prepared statement
            $checkStmt = $pdo->prepare('SELECT id FROM users WHERE username = :username LIMIT 1');
            $checkStmt->execute([':username' => $username]);
            if ($checkStmt->fetch()) {
                throw new InvalidArgumentException('That username is already in use. Please assign a unique username.');
            }

            $passwordHash = password_hash($password, PASSWORD_ARGON2ID);

            $pdo->beginTransaction();
            $insertStmt = $pdo->prepare(
                "INSERT INTO users (username, password, full_name, role, phone, status)
                 VALUES (:username, :password, :full_name, 'rider', :phone, 'active')"
            );
            $insertStmt->execute([
                ':username'  => $username,
                ':password'  => $passwordHash,
                ':full_name' => $fullName,
                ':phone'     => $phone,
            ]);
            $pdo->commit();

            // Policy P5: Log rider creation without storing or printing the password
            logAuditEvent($pdo, 'rider.created', $adminId, $username, 'Admin created new active rider account');

            $success = 'Rider account for "' . $fullName . '" (@' . $username . ') created successfully. Share the initial password with the rider securely.';
            $fullNameInput = $usernameInput = $phoneInput = '';
        } elseif ($action === 'toggle_status') {
            // Policy P1: Disable rider account on the day a rider leaves (or re-enable)
            $riderId   = filter_var($_POST['rider_id'] ?? null, FILTER_VALIDATE_INT);
            $newStatus = (string)($_POST['new_status'] ?? '');

            if (!$riderId || !in_array($newStatus, ['active', 'disabled'], true)) {
                throw new InvalidArgumentException('Invalid rider status request.');
            }

            $updateStmt = $pdo->prepare(
                "UPDATE users SET status = :status WHERE id = :id AND role = 'rider'"
            );
            $updateStmt->execute([
                ':status' => $newStatus,
                ':id'     => $riderId,
            ]);

            if ($updateStmt->rowCount() === 0) {
                throw new RuntimeException('Rider account not found or status unchanged.');
            }

            logAuditEvent(
                $pdo,
                'rider.status_changed',
                $adminId,
                'rider_id:' . $riderId,
                'Rider account status set to: ' . $newStatus
            );

            $success = 'Rider account #' . $riderId . ' has been marked as ' . strtoupper($newStatus) . '.';
        } else {
            throw new InvalidArgumentException('Unsupported operation requested.');
        }
    } catch (InvalidArgumentException | RuntimeException $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        $error = $e->getMessage();
    } catch (PDOException $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('[ParcelTrack Admin Rider DB Error] ' . $e->getMessage());
        if ($e->getCode() === '23000') {
            $error = 'That username is already in use. Please assign a unique username.';
        } else {
            http_response_code(500);
            $error = 'Unable to complete the rider operation right now.';
        }
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('[ParcelTrack Admin Rider Unexpected Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'An unexpected error occurred. Please try again.';
    }
}

// Fetch riders using prepared statement (exclude password hash column!)
$riders = [];
try {
    $ridersStmt = $pdo->query(
        "SELECT id, username, full_name, phone, status, created_at
         FROM users
         WHERE role = 'rider'
         ORDER BY id DESC"
    );
    $riders = $ridersStmt->fetchAll();
} catch (PDOException $e) {
    error_log('[ParcelTrack Load Riders Error] ' . $e->getMessage());
    if ($error === '') {
        $error = 'Unable to load the rider directory at this moment.';
    }
}

include __DIR__ . '/../header.php';
?>

<div class="card" style="max-width: 700px; margin: 1rem auto;">
    <h2 class="card-title">Create New Rider Account (Admin Portal)</h2>
    <p style="color: var(--text-muted); font-size: 0.9rem; margin-bottom: 1.5rem;">
        Admins must assign a <strong>unique password</strong> for every new rider (Policy P2: minimum 10 characters with letters and numbers/symbols).
    </p>

    <?php if ($error !== ''): ?>
        <div class="alert alert-danger"><?php echo e($error); ?></div>
    <?php endif; ?>

    <?php if ($success !== ''): ?>
        <div class="alert alert-success"><?php echo e($success); ?></div>
    <?php endif; ?>

    <form action="admin_create_rider.php" method="POST" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?php echo e(csrf_token()); ?>">
        <input type="hidden" name="action" value="create_rider">

        <div class="form-group">
            <label for="full_name">Rider Full Name</label>
            <input type="text" id="full_name" name="full_name" class="form-control"
                   placeholder="e.g. Mohd Daniel bin Razak" minlength="2" maxlength="100"
                   value="<?php echo e($fullNameInput); ?>" required>
        </div>

        <div class="form-group">
            <label for="username">Username (Unique identifier)</label>
            <input type="text" id="username" name="username" class="form-control"
                   placeholder="e.g. rider_daniel" minlength="3" maxlength="50"
                   value="<?php echo e($usernameInput); ?>" required>
        </div>

        <div class="form-group">
            <label for="phone">Contact Phone Number</label>
            <input type="text" id="phone" name="phone" class="form-control"
                   placeholder="e.g. 017-8899001" minlength="9" maxlength="20"
                   value="<?php echo e($phoneInput); ?>" required>
            <small style="color: var(--text-muted); font-size: 0.8rem;">Valid phone format (9–15 digits, e.g. 017-8899001 or +6012-3456789).</small>
        </div>

        <div style="background: #f8fafc; padding: 1.2rem; border-radius: 8px; border: 1px solid var(--border); margin-bottom: 1.2rem;">
            <h4 style="margin-bottom: 0.8rem; color: var(--dark); font-size: 0.95rem;">
                Custom Rider Password (Security Policy P2)
            </h4>

            <div class="form-group">
                <label for="rider_password">Input Password (Min. 10 characters)</label>
                <input type="password" id="rider_password" name="password" class="form-control"
                       placeholder="At least 10 chars with letters & numbers/symbols"
                       minlength="10" maxlength="128" required>
                <small style="color: var(--text-muted); font-size: 0.8rem;">Do not reuse default passwords. Enter a unique password for each rider.</small>
            </div>

            <div class="form-group">
                <label for="confirm_password">Confirm Password</label>
                <input type="password" id="confirm_password" name="confirm_password" class="form-control"
                       placeholder="Re-type password to confirm" minlength="10" maxlength="128" required>
            </div>

            <div style="margin-top: 0.5rem;">
                <label style="font-size: 0.85rem; font-weight: normal; cursor: pointer;">
                    <input type="checkbox" id="toggle_rider_pw"> Show Password characters
                </label>
            </div>
        </div>

        <button type="submit" class="btn btn-primary" style="width: 100%;">Create Rider Account</button>
    </form>
</div>

<!-- List of Existing Riders with Disable / Activate Control (Policy P1) -->
<div class="card">
    <h3 class="card-title">Registered Delivery Riders</h3>
    <div class="table-responsive">
        <table class="table">
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Full Name</th>
                    <th>Username</th>
                    <th>Phone</th>
                    <th>Status</th>
                    <th>Access Control (Policy P1)</th>
                </tr>
            </thead>
            <tbody>
                <?php if (count($riders) > 0): ?>
                    <?php foreach ($riders as $r): ?>
                        <tr>
                            <td><?php echo e((string)$r['id']); ?></td>
                            <td><strong><?php echo e($r['full_name']); ?></strong></td>
                            <td><code><?php echo e($r['username']); ?></code></td>
                            <td><?php echo e($r['phone']); ?></td>
                            <td>
                                <?php if ($r['status'] === 'active'): ?>
                                    <span class="badge badge-delivered">active</span>
                                <?php else: ?>
                                    <span class="badge badge-failed">disabled</span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <form action="admin_create_rider.php" method="POST" style="display:inline;">
                                    <input type="hidden" name="csrf_token" value="<?php echo e(csrf_token()); ?>">
                                    <input type="hidden" name="action" value="toggle_status">
                                    <input type="hidden" name="rider_id" value="<?php echo e((string)$r['id']); ?>">
                                    <?php if ($r['status'] === 'active'): ?>
                                        <input type="hidden" name="new_status" value="disabled">
                                        <button type="submit" class="btn btn-danger btn-sm">Disable Rider</button>
                                    <?php else: ?>
                                        <input type="hidden" name="new_status" value="active">
                                        <button type="submit" class="btn btn-success btn-sm">Re-activate</button>
                                    <?php endif; ?>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php else: ?>
                    <tr><td colspan="6">No riders found.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<!-- External JS keeps Content-Security-Policy strict (script-src 'self') -->
<script src="rider_form.js"></script>

<?php include __DIR__ . '/../footer.php'; ?>
