<?php
// Admin rider account management

require_once __DIR__ . '/../db/db.php';
$pdo = $GLOBALS['pdo'];

// Item 2a - A01: Role-Based Access Control (admin-only access)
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
        // A01: CSRF Protection
        verify_csrf($_POST['csrf_token'] ?? null);

        if ($action === 'create_rider') {
            $fullNameInput = trim((string)($_POST['full_name'] ?? ''));
            $usernameInput = trim((string)($_POST['username'] ?? ''));
            $phoneInput    = trim((string)($_POST['phone'] ?? ''));
            $password      = (string)($_POST['password'] ?? '');
            $confirm       = (string)($_POST['confirm_password'] ?? '');

            // Validate user input
            $fullName = validateFullName($fullNameInput);
            $username = validateUsername($usernameInput);
            $phone    = validatePhone($phoneInput);

            // Item 2b - Policy P2: Password Requirements
            validatePasswordPolicy($password, $username);
            if ($password !== $confirm) {
                throw new InvalidArgumentException('Passwords do not match. Please re-type carefully.');
            }

            // Item 2a - A05: SQL Injection Prevention (check duplicate username)
            $checkStmt = $pdo->prepare('SELECT id FROM users WHERE username = :username LIMIT 1');
            $checkStmt->execute([':username' => $username]);
            if ($checkStmt->fetch()) {
                throw new InvalidArgumentException('That username is already in use. Please assign a unique username.');
            }

            // Item 2a - A04: Argon2id Password Hashing
            $passwordHash = password_hash($password, PASSWORD_ARGON2ID);

            $pdo->beginTransaction();
            // Item 2b - Policy P1: Least Privilege (assign rider role)
            // A05: SQL Injection Prevention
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

            // Item 2b - Policy P5: Rider Account Creation Logging
            logAuditEvent($pdo, 'rider.created', $adminId, $username, 'Admin created new active rider account');

            $success = 'Rider account for "' . $fullName . '" (@' . $username . ') created successfully. Share the initial password with the rider securely.';
            $fullNameInput = $usernameInput = $phoneInput = '';
        } elseif ($action === 'toggle_status') {
            // Item 2b - Policy P1: Rider Account Status Management
            $riderId   = filter_var($_POST['rider_id'] ?? null, FILTER_VALIDATE_INT);
            $newStatus = (string)($_POST['new_status'] ?? '');

            // Rider ID and Status Validation
            if (!$riderId || !in_array($newStatus, ['active', 'disabled'], true)) {
                throw new InvalidArgumentException('Invalid rider status request.');
            }

            // A05: SQL Injection Prevention
            // Policy P1: Restrict Updates to Rider Accounts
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

            // Item 2b - Policy P5: Rider Status Change Logging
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
    }  catch (PDOException $e) {
        // Item 2c - A10: Database Exception Handling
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
        error_log('[ParcelTrack Admin Rider Unexpected Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'An unexpected error occurred. Please try again.';
    }
}

// Fetch registered riders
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
    // Item 2c - A10: Rider Retrieval Error Handling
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
        <!-- A05: XSS Prevention -->
        <div class="alert alert-danger"><?php echo e($error); ?></div>
    <?php endif; ?>

    <?php if ($success !== ''): ?>
        <div class="alert alert-success"><?php echo e($success); ?></div>
    <?php endif; ?>

    <form action="admin_create_rider.php" method="POST" autocomplete="off">
        <!-- A01: CSRF Protection -->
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
                            <!-- A05: XSS Prevention through Output Encoding -->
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
                                    <!-- A01: CSRF Protection -->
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


<script src="rider_form.js"></script>

<?php include __DIR__ . '/../footer.php'; ?>
