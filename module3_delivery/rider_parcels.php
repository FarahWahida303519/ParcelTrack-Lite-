<?php
/**
 * module3_delivery/rider_parcels.php
 * Module 3: Rider Assigned Deliveries View (Owner: Member 3)
 *
 * RUBRIC & LECTURE SLIDE ALIGNMENT:
 * - Item 1a & 1b (Functionality & Data Handling):
 *     Displays only parcels assigned to the currently logged-in Rider.
 * - Item 2a Control 1 (A01:2025 Broken Access Control, Slides 6-13):
 *     Server-side requireRole($pdo, ..., 'rider') + SQL strictly scoped to $_SESSION['user_id'].
 * - Item 2a Control 5 (A05:2025 SQL Injection, Slides 30-33):
 *     Uses PDO prepared statement with parameter binding.
 * - Item 2a Control 6 (A05:2025 Stored XSS, Slides 34-37):
 *     All database fields (tracking_number, recipient_name, phone, address, weight, status) encoded with e().
 * - Item 2c & A10:2025 (Fail Closed, Slides 55-58):
 *     Database errors caught safely and logged privately without exposing SQL details.
 */

require_once __DIR__ . '/../db.php';
$pdo = $GLOBALS['pdo'];

// ============================================================================
// CONTROL 1 (A01:2025 & Policy P1): Server-Side Rider Role Enforcement
// Redirects guests to login; sends HTTP 403 Forbidden for Admin/Seller.
// ============================================================================
requireRole($pdo, '../module1_user/login.php', 'rider');

// Take rider identity strictly from server-side session
$riderId = (int)$_SESSION['user_id'];
$error   = '';
$parcels = [];

try {
    // Control 1 & 5 (A01 + A05): Parameterised query scoped strictly to assigned_rider_id
    $stmt = $pdo->prepare(
        'SELECT id, tracking_number, recipient_name, recipient_phone,
                recipient_address, parcel_weight, current_status
         FROM parcels
         WHERE assigned_rider_id = :rider_id
         ORDER BY id DESC'
    );
    $stmt->execute([':rider_id' => $riderId]);
    $parcels = $stmt->fetchAll();
} catch (PDOException $e) {
    // Exception Handler (A10:2025): Log SQL error privately, show generic message
    error_log('[ParcelTrack Rider Parcels DB Error] ' . $e->getMessage());
    http_response_code(500);
    $error = 'Unable to load your assigned deliveries right now. Please try again later.';
} catch (Throwable $e) {
    error_log('[ParcelTrack Rider Parcels Unexpected Error] ' . $e->getMessage());
    http_response_code(500);
    $error = 'An unexpected error occurred while loading deliveries.';
}

include __DIR__ . '/../header.php';
?>

<div class="card">
    <h2 class="card-title">My Assigned Deliveries</h2>
    <p style="color: var(--text-muted); font-size: 0.9rem; margin-bottom: 1.5rem;">
        List of parcels currently assigned to you for delivery.
    </p>

    <?php if ($error !== ''): ?>
        <div class="alert alert-danger"><?php echo e($error); ?></div>
    <?php endif; ?>

    <div class="table-responsive">
        <table class="table">
            <thead>
                <tr>
                    <th>Tracking #</th>
                    <th>Recipient</th>
                    <th>Contact Phone</th>
                    <th>Delivery Address</th>
                    <th>Weight</th>
                    <th>Status</th>
                    <th>Action</th>
                </tr>
            </thead>
            <tbody>
                <?php if (count($parcels) > 0): ?>
                    <?php foreach ($parcels as $p): ?>
                        <?php
                            $st = (string)$p['current_status'];
                            $statusClass = 'badge-assigned';
                            if ($st === 'Out for Delivery') $statusClass = 'badge-out-for-delivery';
                            elseif ($st === 'Delivered') $statusClass = 'badge-delivered';
                            elseif ($st === 'Failed') $statusClass = 'badge-failed';
                        ?>
                        <tr>
                            <!-- Control 6 (A05:2025, Slide 34): Escape all DB fields with e() to prevent Stored XSS -->
                            <td><strong><?php echo e($p['tracking_number']); ?></strong></td>
                            <td><?php echo e($p['recipient_name']); ?></td>
                            <td>
                                <a href="tel:<?php echo e($p['recipient_phone']); ?>" style="color: var(--secondary); font-weight: 500;">
                                    <?php echo e($p['recipient_phone']); ?>
                                </a>
                            </td>
                            <td><?php echo e($p['recipient_address']); ?></td>
                            <td><?php echo e((string)$p['parcel_weight']); ?> kg</td>
                            <td><span class="badge <?php echo e($statusClass); ?>"><?php echo e($st); ?></span></td>
                            <td>
                                <a href="update_status.php?parcel_id=<?php echo (int)$p['id']; ?>" class="btn btn-primary btn-sm">
                                    Update Status
                                </a>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php else: ?>
                    <tr>
                        <td colspan="7" style="text-align: center; color: var(--text-muted); padding: 2rem;">
                            You have no assigned deliveries at this time.
                        </td>
                    </tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include __DIR__ . '/../footer.php'; ?>
