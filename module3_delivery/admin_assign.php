<?php

// Database connection
require_once __DIR__ . '/../db/db.php';
$pdo = $GLOBALS['pdo'];

// Allow admin access only
requireRole($pdo, '../module1_user/login.php', 'admin');

// Initialize messages
$error = '';
$success = '';

// Process form submission
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Get admin ID from session
    $adminId = (int)$_SESSION['user_id'];

    try {
        // Exception Handler 1 : Verify CSRF token
        verify_csrf($_POST['csrf_token'] ?? null);

        // Exception Handler 2 : Validate numeric IDs
        $parcelId = filter_input(INPUT_POST, 'parcel_id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $riderId  = filter_input(INPUT_POST, 'rider_id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

        // Check for invalid IDs
        if (!$parcelId || !$riderId) {
            throw new InvalidArgumentException('Please select both a valid parcel and an active rider.');
        }

        // Check if parcel exists
        $parcelCheck = $pdo->prepare(
            'SELECT id, tracking_number, current_status FROM parcels WHERE id = :id LIMIT 1'
        );
        $parcelCheck->execute([':id' => $parcelId]);
        $parcelRow = $parcelCheck->fetch();

        // Handle missing parcel
        if (!$parcelRow) {
            http_response_code(404);
            throw new RuntimeException('Selected parcel record was not found.');
        }

        // Prevent reassignment of completed parcels
        if (in_array($parcelRow['current_status'], ['Delivered', 'Failed'], true)) {
            throw new InvalidArgumentException('Completed parcels (Delivered or Failed) cannot be reassigned.');
        }

        // Verify active rider
        $riderCheck = $pdo->prepare(
            "SELECT id, full_name FROM users WHERE id = :id AND role = 'rider' AND status = 'active' LIMIT 1"
        );
        $riderCheck->execute([':id' => $riderId]);
        $riderRow = $riderCheck->fetch();

        // Reject invalid or inactive rider
        if (!$riderRow) {
            throw new InvalidArgumentException('Selected rider is invalid or currently disabled.');
        }

        // Get rider name and tracking number
        $riderName = (string)$riderRow['full_name'];
        $trackingNumber = (string)$parcelRow['tracking_number'];

        // Start database transaction
        $pdo->beginTransaction();

        // Update parcel using prepared statement
        $updateStmt = $pdo->prepare(
            "UPDATE parcels
             SET assigned_rider_id = :rider_id, current_status = 'Assigned'
             WHERE id = :parcel_id"
        );
        $updateStmt->execute([
            ':rider_id'  => $riderId,
            ':parcel_id' => $parcelId,
        ]);

        // Record status history
        $histStmt = $pdo->prepare(
            "INSERT INTO parcel_status_history (parcel_id, status, changed_by_user_id, notes)
             VALUES (:parcel_id, 'Assigned', :changed_by_user_id, :notes)"
        );
        $histStmt->execute([
            ':parcel_id'          => $parcelId,
            ':changed_by_user_id' => $adminId,
            ':notes'              => 'Assigned to ' . $riderName,
        ]);

        // Commit transaction
        $pdo->commit();

        // Log assignment without personal addresses
        logAuditEvent(
            $pdo,
            'parcel.assigned',
            $adminId,
            $trackingNumber,
            'Admin assigned parcel to rider_id:' . $riderId
        );

        // Set success message
        $success = 'Parcel ' . $trackingNumber . ' successfully assigned to ' . $riderName . '!';
    } catch (InvalidArgumentException | RuntimeException $e) {
        // Handle validation and runtime errors
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        $error = $e->getMessage();
    } catch (PDOException $e) {
        // Handle database errors
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('[ParcelTrack Admin Assign DB Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'Unable to assign parcel right now due to a system error. Please try again.';
    } catch (Throwable $e) {
        // Exception Handler : Handle unexpected errors
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('[ParcelTrack Admin Assign Unexpected Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'An unexpected error occurred. Please try again.';
    }
}

// Initialize arrays
$activeRiders = [];
$unassignedParcels = [];
$allParcels = [];

try {
    // Retrieve active riders
    $ridersStmt = $pdo->query(
        "SELECT id, full_name, phone FROM users WHERE role = 'rider' AND status = 'active' ORDER BY full_name ASC"
    );
    $activeRiders = $ridersStmt->fetchAll();

    // Retrieve registered or unassigned parcels
    $unassignedStmt = $pdo->query(
        "SELECT id, tracking_number, recipient_name, recipient_address
         FROM parcels
         WHERE current_status = 'Registered' OR assigned_rider_id IS NULL
         ORDER BY id DESC"
    );
    $unassignedParcels = $unassignedStmt->fetchAll();

    // Retrieve all parcels with seller and rider details
    $parcelsStmt = $pdo->query(
        "SELECT p.id, p.tracking_number, p.recipient_name, p.recipient_address, p.current_status,
                s.full_name AS seller_name, r.full_name AS rider_name
         FROM parcels p
         LEFT JOIN users s ON p.seller_id = s.id
         LEFT JOIN users r ON p.assigned_rider_id = r.id
         ORDER BY p.id DESC"
    );
    $allParcels = $parcelsStmt->fetchAll();
} catch (PDOException $e) {
    // Handle data loading errors
    error_log('[ParcelTrack Admin Assign Load Error] ' . $e->getMessage());
    if ($error === '') {
        $error = 'Unable to load dispatch records right now. Please try again later.';
    }
}

// Include page header
include __DIR__ . '/../header.php';
?>

<div class="card">
    <h2 class="card-title">Assign Parcels to Delivery Riders</h2>

    <!-- Display error message -->
    <?php if ($error !== ''): ?>
        <div class="alert alert-danger"><?php echo e($error); ?></div>
    <?php endif; ?>

    <!-- Display success message -->
    <?php if ($success !== ''): ?>
        <div class="alert alert-success"><?php echo e($success); ?></div>
    <?php endif; ?>

    <!-- Assignment form -->
    <form action="admin_assign.php" method="POST" style="max-width: 600px; margin-bottom: 2rem; background: #f8fafc; padding: 1.2rem; border-radius: 8px; border: 1px solid var(--border);">
        <!-- CSRF token (A01:2025) -->
        <input type="hidden" name="csrf_token" value="<?php echo e(csrf_token()); ?>">

        <h4 style="margin-bottom: 1rem; color: var(--dark);">Dispatch / Assign Parcel</h4>

        <!-- Parcel selection -->
        <div class="form-group">
            <label for="parcel_id">Select Parcel</label>
            <select id="parcel_id" name="parcel_id" class="form-control" required>
                <option value="">-- Choose Parcel to Assign --</option>
                <?php foreach ($unassignedParcels as $p): ?>
                    <option value="<?php echo (int)$p['id']; ?>">
                        <?php echo e($p['tracking_number']); ?> - <?php echo e($p['recipient_name']); ?> (<?php echo e(substr((string)$p['recipient_address'], 0, 30)); ?>...)
                    </option>
                <?php endforeach; ?>
            </select>
        </div>

        <!-- Rider selection -->
        <div class="form-group">
            <label for="rider_id">Assign to Active Rider</label>
            <select id="rider_id" name="rider_id" class="form-control" required>
                <option value="">-- Choose Rider --</option>
                <?php foreach ($activeRiders as $r): ?>
                    <option value="<?php echo (int)$r['id']; ?>">
                        <?php echo e($r['full_name']); ?> (<?php echo e($r['phone']); ?>)
                    </option>
                <?php endforeach; ?>
            </select>
        </div>

        <!-- Submit assignment -->
        <button type="submit" class="btn btn-primary">Assign Parcel</button>
    </form>

    <!-- Display current dispatch status -->
    <h3 class="card-title">Current Dispatch Status</h3>
    <div class="table-responsive">
        <table class="table">
            <thead>
                <tr>
                    <th>Tracking #</th>
                    <th>Seller</th>
                    <th>Recipient</th>
                    <th>Address</th>
                    <th>Assigned Rider</th>
                    <th>Status</th>
                </tr>
            </thead>
            <tbody>
                <?php if (count($allParcels) > 0): ?>
                    <?php foreach ($allParcels as $row): ?>
                        <?php
                            // Set parcel status badge
                            $st = (string)$row['current_status'];
                            $statusClass = 'badge-registered';
                            if ($st === 'Assigned') $statusClass = 'badge-assigned';
                            elseif ($st === 'Out for Delivery') $statusClass = 'badge-out-for-delivery';
                            elseif ($st === 'Delivered') $statusClass = 'badge-delivered';
                            elseif ($st === 'Failed') $statusClass = 'badge-failed';
                        ?>
                        <tr>
                            <!-- Control 6 (A05:2025): Escape output to prevent XSS -->
                            <td><strong><?php echo e($row['tracking_number']); ?></strong></td>
                            <td><?php echo e($row['seller_name']); ?></td>
                            <td><?php echo e($row['recipient_name']); ?></td>
                            <td><?php echo e($row['recipient_address']); ?></td>
                            <td>
                                <?php if (!empty($row['rider_name'])): ?>
                                    <span style="color: var(--primary); font-weight: 500;"><?php echo e($row['rider_name']); ?></span>
                                <?php else: ?>
                                    <span style="color: var(--text-muted); font-style: italic;">Unassigned</span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <span class="badge <?php echo e($statusClass); ?>"><?php echo e($st); ?></span>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php else: ?>
                    <tr><td colspan="6">No parcels registered yet.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<!-- Include page footer -->
<?php include __DIR__ . '/../footer.php'; ?>