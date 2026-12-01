<?php
/**
 * module1_user/audit_logs.php
 * Module 1: Admin Security & Authentication Audit Log Viewer (Policy P5 & A09:2025)
 *
 * Security Controls Applied:
 * - A01:2025 Broken Access Control: Admin-only access via requireRole().
 * - A05:2025 Injection & XSS: Allow-listed event filter, parameterised query, e() output encoding.
 * - Policy P5: Displays logins, failed logins, lockouts, access denials, and rider/password changes WITHOUT passwords.
 * - A10:2025 / Criterion 2c: Catches query/filter errors safely without leaking SQL details.
 */

require_once __DIR__ . '/../db.php';
$pdo = $GLOBALS['pdo'];

// Server-side Admin role check (HTTP 403 for Seller/Rider)
requireRole($pdo, 'login.php', 'admin');

$allowedEvents = [
    'login.success',
    'login.failed',
    'login.locked_out',
    'login.disabled_denied',
    'logout',
    'seller.registered',
    'rider.created',
    'rider.status_changed',
    'password.changed',
    'password.change_failed',
    'access.denied',
];

$eventFilter = (string)($_GET['event'] ?? '');
$error = '';
$logs = [];

try {
    if ($eventFilter !== '' && !in_array($eventFilter, $allowedEvents, true)) {
        throw new InvalidArgumentException('Invalid audit log filter selected.');
    }

    if ($eventFilter !== '') {
        $stmt = $pdo->prepare(
            'SELECT a.id, a.event_type, a.target_info, a.ip_address, a.details, a.created_at, u.username AS actor_username
             FROM audit_logs a
             LEFT JOIN users u ON a.actor_user_id = u.id
             WHERE a.event_type = :event_type
             ORDER BY a.id DESC
             LIMIT 100'
        );
        $stmt->execute([':event_type' => $eventFilter]);
    } else {
        $stmt = $pdo->query(
            'SELECT a.id, a.event_type, a.target_info, a.ip_address, a.details, a.created_at, u.username AS actor_username
             FROM audit_logs a
             LEFT JOIN users u ON a.actor_user_id = u.id
             ORDER BY a.id DESC
             LIMIT 100'
        );
    }
    $logs = $stmt->fetchAll();
} catch (InvalidArgumentException $e) {
    $error = $e->getMessage();
    $eventFilter = '';
} catch (PDOException $e) {
    error_log('[ParcelTrack Audit Logs DB Error] ' . $e->getMessage());
    http_response_code(500);
    $error = 'Unable to retrieve security audit logs right now.';
} catch (Throwable $e) {
    error_log('[ParcelTrack Audit Logs Unexpected Error] ' . $e->getMessage());
    http_response_code(500);
    $error = 'An unexpected error occurred while loading audit logs.';
}

include __DIR__ . '/../header.php';
?>

<div class="card">
    <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem; margin-bottom: 1rem;">
        <div>
            <h2 class="card-title" style="margin-bottom: 0.2rem; border: none;">Security & Authentication Audit Logs</h2>
            <p style="color: var(--text-muted); font-size: 0.9rem;">
                Policy P5 & A09:2025 — Tracks logins, failed attempts, lockouts, and access denials without logging passwords.
            </p>
        </div>
    </div>

    <?php if ($error !== ''): ?>
        <div class="alert alert-danger"><?php echo e($error); ?></div>
    <?php endif; ?>

    <form action="audit_logs.php" method="GET" style="margin-bottom: 1.5rem; display: flex; gap: 0.5rem; max-width: 480px; flex-wrap: wrap;">
        <select name="event" class="form-control" style="flex: 1;">
            <option value="">-- All Security Events --</option>
            <?php foreach ($allowedEvents as $ev): ?>
                <option value="<?php echo e($ev); ?>" <?php echo $eventFilter === $ev ? 'selected' : ''; ?>>
                    <?php echo e($ev); ?>
                </option>
            <?php endforeach; ?>
        </select>
        <button type="submit" class="btn btn-primary btn-sm">Filter</button>
        <?php if ($eventFilter !== ''): ?>
            <a href="audit_logs.php" class="btn btn-secondary btn-sm">Clear</a>
        <?php endif; ?>
    </form>

    <div class="table-responsive">
        <table class="table">
            <thead>
                <tr>
                    <th>Time</th>
                    <th>Event</th>
                    <th>Actor</th>
                    <th>Target</th>
                    <th>IP Address</th>
                    <th>Details</th>
                </tr>
            </thead>
            <tbody>
                <?php if (count($logs) > 0): ?>
                    <?php foreach ($logs as $log): ?>
                        <?php
                            $badgeClass = 'badge-assigned';
                            if (in_array($log['event_type'], ['login.failed', 'login.locked_out', 'login.disabled_denied', 'access.denied', 'password.change_failed'], true)) {
                                $badgeClass = 'badge-failed';
                            } elseif (in_array($log['event_type'], ['login.success', 'rider.created', 'seller.registered', 'password.changed'], true)) {
                                $badgeClass = 'badge-delivered';
                            }
                        ?>
                        <tr>
                            <td><?php echo e($log['created_at']); ?></td>
                            <td><span class="badge <?php echo e($badgeClass); ?>"><?php echo e($log['event_type']); ?></span></td>
                            <td><?php echo $log['actor_username'] ? e($log['actor_username']) : '<span style="color:var(--text-muted);">-</span>'; ?></td>
                            <td><?php echo $log['target_info'] ? '<code>' . e($log['target_info']) . '</code>' : '-'; ?></td>
                            <td><code><?php echo e($log['ip_address']); ?></code></td>
                            <td><?php echo e($log['details']); ?></td>
                        </tr>
                    <?php endforeach; ?>
                <?php else: ?>
                    <tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:1.5rem;">No security events recorded yet.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include __DIR__ . '/../footer.php'; ?>
