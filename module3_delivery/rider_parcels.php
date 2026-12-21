<?php

// Database connection
require_once __DIR__ . '/../db/db.php';
$pdo = $GLOBALS['pdo'];

// Allow rider access only
requireRole($pdo, '../module1_user/login.php', 'rider');

// Get rider ID from session
$riderId = (int)$_SESSION['user_id'];
$error   = '';
$parcels = [];

try {
    // Get parcels assigned to the rider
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
    // Handle database errors
    error_log('[ParcelTrack Rider Parcels DB Error] ' . $e->getMessage());
    http_response_code(500);
    $error = 'Unable to load your assigned deliveries right now. Please try again later.';
} catch (Throwable $e) {
    // Handle unexpected errors
    error_log('[ParcelTrack Rider Parcels Unexpected Error] ' . $e->getMessage());
    http_response_code(500);
    $error = 'An unexpected error occurred while loading deliveries.';
}

// Include header
include __DIR__ . '/../header.php';
?>

<div class="card">
    <h2 class="card-title">My Assigned Deliveries</h2>
    <p style="color: var(--text-muted); font-size: 0.9rem; margin-bottom: 1.5rem;">
        List of parcels currently assigned to you for delivery.
    </p>

    <!-- Display error message -->
    <?php if ($error !== ''): ?>
        <div class="alert alert-danger"><?php echo e($error); ?></div>
    <?php endif; ?>

    <!-- Display parcel list -->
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
                            // Set status badge
                            $st = (string)$p['current_status'];
                            $statusClass = 'badge-assigned';
                            if ($st === 'Out for Delivery') $statusClass = 'badge-out-for-delivery';
                            elseif ($st === 'Delivered') $statusClass = 'badge-delivered';
                            elseif ($st === 'Failed') $statusClass = 'badge-failed';
                        ?>
                        <tr>
                            <!-- Escape output to prevent XSS -->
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
                                <!-- Update parcel status -->
                                <a href="update_status.php?parcel_id=<?php echo (int)$p['id']; ?>" class="btn btn-primary btn-sm">
                                    Update Status
                                </a>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php else: ?>
                    <!-- No assigned parcels -->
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

<!-- Include footer -->
<?php include __DIR__ . '/../footer.php'; ?>