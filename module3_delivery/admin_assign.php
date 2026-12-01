<?php
/**
 * module3_delivery/admin_assign.php
 * Module 3: Secure Parcel Dispatch & Rider Assignment (Owner: Member 3)
 *
 * RUBRIC & LECTURE SLIDE ALIGNMENT:
 * - Item 1a & 1b (Functionality & Data Handling):
 *     Admin assigns registered/pending parcels to active riders and records status history.
 * - Item 2a Control 2 (A01:2025 Broken Access Control & CSRF, Slides 10-13):
 *     Server-side requireRole($pdo, ..., 'admin') returns HTTP 403 for Riders/Sellers.
 *     Verifies CSRF token on POST and uses session user_id (never $_POST) for history logging.
 * - Item 2a Control 4 & Policy P5 (Logging & Accountability, Slides 51-54):
 *     Records changed_by_user_id + timestamp in parcel_status_history and logs event in audit_logs
 *     WITHOUT logging consumer personal addresses or phone numbers.
 * - Item 2a Control 5 (A05:2025 SQL Injection, Slides 30-33):
 *     All SELECT, UPDATE, and INSERT queries use PDO prepared statements.
 * - Item 2a Control 6 (A05:2025 XSS, Slides 34-37):
 *     Every database field (tracking_number, recipient_name, address, rider_name) encoded with e().
 * - Item 2b Policy P1 (Access Control):
 *     Verifies target rider exists, has role='rider', and status='active' before assigning.
 * - Item 2c & A10:2025 (Fail Closed, Slides 55-58 & 82):
 *     Atomic DB transaction (beginTransaction/commit/rollBack) + 5 safe exception handlers.
 */

require_once __DIR__ . '/../db.php';
$pdo = $GLOBALS['pdo'];

// ============================================================================
// CONTROL 2 (A01:2025 & Policy P1): Server-Side Admin Role Enforcement
// Blocks Riders, Sellers, and Public guests with HTTP 403 + audit log entry.
// ============================================================================
requireRole($pdo, '../module1_user/login.php', 'admin');

$error = '';
$success = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Take admin identity strictly from server-side session (Slide 73)
    $adminId = (int)$_SESSION['user_id'];

    try {
        // Exception Handler 1 (A01:2025): Verify CSRF token on POST
        verify_csrf($_POST['csrf_token'] ?? null);

        // Exception Handler 2 (A05/A10:2025): Validate numeric IDs strictly
        $parcelId = filter_input(INPUT_POST, 'parcel_id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $riderId  = filter_input(INPUT_POST, 'rider_id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

        if (!$parcelId || !$riderId) {
            throw new InvalidArgumentException('Please select both a valid parcel and an active rider.');
        }

        // Verify target parcel exists and can be assigned (cannot reassign Delivered/Failed parcels)
        $parcelCheck = $pdo->prepare(
            'SELECT id, tracking_number, current_status FROM parcels WHERE id = :id LIMIT 1'
        );
        $parcelCheck->execute([':id' => $parcelId]);
        $parcelRow = $parcelCheck->fetch();

        if (!$parcelRow) {
            http_response_code(404);
            throw new RuntimeException('Selected parcel record was not found.');
        }

        if (in_array($parcelRow['current_status'], ['Delivered', 'Failed'], true)) {
            throw new InvalidArgumentException('Completed parcels (Delivered or Failed) cannot be reassigned.');
        }

        // Policy P1: Verify target user is an ACTIVE rider (never assign to disabled rider or non-rider)
        $riderCheck = $pdo->prepare(
            "SELECT id, full_name FROM users WHERE id = :id AND role = 'rider' AND status = 'active' LIMIT 1"
        );
        $riderCheck->execute([':id' => $riderId]);
        $riderRow = $riderCheck->fetch();

        if (!$riderRow) {
            throw new InvalidArgumentException('Selected rider is invalid or currently disabled.');
        }

        $riderName = (string)$riderRow['full_name'];
        $trackingNumber = (string)$parcelRow['tracking_number'];

        // ====================================================================
        // A10:2025 TRANSACTION (Slide 82): Update parcel & insert status history
        // atomically; if either fails, rollBack() keeps database consistent.
        // ====================================================================
        $pdo->beginTransaction();

        // Control 5 (A05:2025): Parameterised UPDATE
        $updateStmt = $pdo->prepare(
            "UPDATE parcels
             SET assigned_rider_id = :rider_id, current_status = 'Assigned'
             WHERE id = :parcel_id"
        );
        $updateStmt->execute([
            ':rider_id'  => $riderId,
            ':parcel_id' => $parcelId,
        ]);

        // Control 4 & Item 1b: Record status change with user & timestamp
        $histStmt = $pdo->prepare(
            "INSERT INTO parcel_status_history (parcel_id, status, changed_by_user_id, notes)
             VALUES (:parcel_id, 'Assigned', :changed_by_user_id, :notes)"
        );
        $histStmt->execute([
            ':parcel_id'          => $parcelId,
            ':changed_by_user_id' => $adminId,
            ':notes'              => 'Assigned to ' . $riderName,
        ]);

        $pdo->commit();

        // Policy P5 / A09:2025: Log assignment without recipient personal addresses
        logAuditEvent(
            $pdo,
            'parcel.assigned',
            $adminId,
            $trackingNumber,
            'Admin assigned parcel to rider_id:' . $riderId
        );

        $success = 'Parcel ' . $trackingNumber . ' successfully assigned to ' . $riderName . '!';
    } catch (InvalidArgumentException | RuntimeException $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        $error = $e->getMessage();
    } catch (PDOException $e) {
        // Exception Handler 4 (A10:2025): Log SQL error privately, show generic message
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('[ParcelTrack Admin Assign DB Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'Unable to assign parcel right now due to a system error. Please try again.';
    } catch (Throwable $e) {
        // Exception Handler 5 (A10:2025): Fail closed
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('[ParcelTrack Admin Assign Unexpected Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'An unexpected error occurred. Please try again.';
    }
}

// Fetch form dropdowns and dispatch list using PDO prepared/safe queries
$activeRiders = [];
$unassignedParcels = [];
$allParcels = [];

try {
    $ridersStmt = $pdo->query(
        "SELECT id, full_name, phone FROM users WHERE role = 'rider' AND status = 'active' ORDER BY full_name ASC"
    );
    $activeRiders = $ridersStmt->fetchAll();

    $unassignedStmt = $pdo->query(
        "SELECT id, tracking_number, recipient_name, recipient_address
         FROM parcels
         WHERE current_status = 'Registered' OR assigned_rider_id IS NULL
         ORDER BY id DESC"
    );
    $unassignedParcels = $unassignedStmt->fetchAll();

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
    error_log('[ParcelTrack Admin Assign Load Error] ' . $e->getMessage());
    if ($error === '') {
        $error = 'Unable to load dispatch records right now. Please try again later.';
    }
}

include __DIR__ . '/../header.php';
?>

<div class="card">
    <h2 class="card-title">Assign Parcels to Delivery Riders</h2>

    <?php if ($error !== ''): ?>
        <div class="alert alert-danger"><?php echo e($error); ?></div>
    <?php endif; ?>

    <?php if ($success !== ''): ?>
        <div class="alert alert-success"><?php echo e($success); ?></div>
    <?php endif; ?>

    <!-- Assignment Form -->
    <form action="admin_assign.php" method="POST" style="max-width: 600px; margin-bottom: 2rem; background: #f8fafc; padding: 1.2rem; border-radius: 8px; border: 1px solid var(--border);">
        <!-- CSRF Protection Token (A01:2025) -->
        <input type="hidden" name="csrf_token" value="<?php echo e(csrf_token()); ?>">

        <h4 style="margin-bottom: 1rem; color: var(--dark);">Dispatch / Assign Parcel</h4>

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

        <button type="submit" class="btn btn-primary">Assign Parcel</button>
    </form>

    <!-- Master List of Parcels & Current Riders -->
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
                            $st = (string)$row['current_status'];
                            $statusClass = 'badge-registered';
                            if ($st === 'Assigned') $statusClass = 'badge-assigned';
                            elseif ($st === 'Out for Delivery') $statusClass = 'badge-out-for-delivery';
                            elseif ($st === 'Delivered') $statusClass = 'badge-delivered';
                            elseif ($st === 'Failed') $statusClass = 'badge-failed';
                        ?>
                        <tr>
                            <!-- Control 6 (A05:2025, Slide 34): All fields encoded with e() to prevent Stored XSS -->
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

<?php include __DIR__ . '/../footer.php'; ?>
