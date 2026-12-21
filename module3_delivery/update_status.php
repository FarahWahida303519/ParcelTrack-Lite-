<?php


// Database connection and helper functions
require_once __DIR__ . '/../db/db.php';
require_once __DIR__ . '/module3_helpers.php';
$pdo = $GLOBALS['pdo'];

// Allow rider access only
requireRole($pdo, '../module1_user/login.php', 'rider');

// Initialize variables
$riderId     = (int)$_SESSION['user_id'];
$parcel      = null;
$historyRows = [];
$accessError = '';
$formError   = '';
$success     = '';

try {
    // Validate parcel ID
    $parcelId = filter_input(INPUT_GET, 'parcel_id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if (!$parcelId) {
        http_response_code(400);
        throw new InvalidArgumentException('Invalid parcel reference provided.');
    }

    // Get parcel details
    $parcelStmt = $pdo->prepare(
        'SELECT id, tracking_number, assigned_rider_id, recipient_name, recipient_phone,
                recipient_address, parcel_weight, current_status, proof_photo
         FROM parcels
         WHERE id = :id
         LIMIT 1'
    );
    $parcelStmt->execute([':id' => $parcelId]);
    $row = $parcelStmt->fetch();

    // Check if the parcel belongs to this rider
    $isAssigned = $row && ((int)$row['assigned_rider_id'] === $riderId);

    if (!$row || !$isAssigned) {
        if ($row && !$isAssigned) {
            // Log unauthorized access attempt
            logAuditEvent(
                $pdo,
                'parcel.idor_denied',
                $riderId,
                'parcel_id:' . $parcelId,
                'Blocked Rider from viewing or updating unassigned parcel'
            );
        }
        http_response_code(404);
        throw new RuntimeException('Parcel record not found.');
    }

    $parcel = $row;
} catch (InvalidArgumentException | RuntimeException $e) {
    // Handle validation and access errors
    $accessError = $e->getMessage();
} catch (PDOException $e) {
    // Handle database errors
    error_log('[ParcelTrack Update Status Load Error] ' . $e->getMessage());
    http_response_code(500);
    $accessError = 'Unable to load parcel details right now. Please try again later.';
} catch (Throwable $e) {
    // Handle unexpected errors
    error_log('[ParcelTrack Update Status Load Unexpected Error] ' . $e->getMessage());
    http_response_code(500);
    $accessError = 'An unexpected error occurred.';
}

// Process status update
if ($parcel !== null && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $newUploadedPath = null;
    $oldProofFile    = (string)($parcel['proof_photo'] ?? '');

    try {
        // Verify CSRF token
        verify_csrf($_POST['csrf_token'] ?? null);

        // Validate status and notes
        $newStatus = validateRiderStatus((string)($_POST['status'] ?? ''));
        $notes     = validateDeliveryNotes((string)($_POST['notes'] ?? ''));

        $photoFilename = $oldProofFile;
        $uploadSha256  = null;

        // Validate and store proof photo
        if (isset($_FILES['proof_photo']) && (int)($_FILES['proof_photo']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
            $uploadResult    = processProofPhotoUpload($_FILES['proof_photo']);
            $photoFilename   = $uploadResult['filename'];
            $uploadSha256    = $uploadResult['sha256'];
            $newUploadedPath = $uploadResult['full_path'];
        }

        // Require proof photo for Delivered or Failed status
        if (in_array($newStatus, ['Delivered', 'Failed'], true) && !isValidStoredProofFilename($photoFilename)) {
            throw new InvalidArgumentException('Please upload a JPG or PNG proof-of-delivery photo for Delivered or Failed outcomes.');
        }

        // Start database transaction
        $pdo->beginTransaction();

        // Update parcel status and proof photo
        $updateStmt = $pdo->prepare(
            'UPDATE parcels
             SET current_status = :status, proof_photo = :proof_photo
             WHERE id = :parcel_id AND assigned_rider_id = :rider_id'
        );
        $updateStmt->execute([
            ':status'      => $newStatus,
            ':proof_photo' => $photoFilename !== '' ? $photoFilename : null,
            ':parcel_id'   => (int)$parcel['id'],
            ':rider_id'    => $riderId,
        ]);

        // Recheck parcel ownership
        $checkOwnerStmt = $pdo->prepare('SELECT id FROM parcels WHERE id = :id AND assigned_rider_id = :rider_id LIMIT 1');
        $checkOwnerStmt->execute([':id' => (int)$parcel['id'], ':rider_id' => $riderId]);
        if (!$checkOwnerStmt->fetch()) {
            throw new RuntimeException('Parcel record not found.');
        }

        // Save status history
        $histStmt = $pdo->prepare(
            'INSERT INTO parcel_status_history (parcel_id, status, changed_by_user_id, notes)
             VALUES (:parcel_id, :status, :changed_by_user_id, :notes)'
        );
        $histStmt->execute([
            ':parcel_id'          => (int)$parcel['id'],
            ':status'             => $newStatus,
            ':changed_by_user_id' => $riderId,
            ':notes'              => $notes !== '' ? $notes : null,
        ]);

        // Commit transaction
        $pdo->commit();

        // Remove old proof photo after successful update
        if ($newUploadedPath !== null && isValidStoredProofFilename($oldProofFile) && $oldProofFile !== $photoFilename) {
            $oldPath = getPrivateProofDirectory() . DIRECTORY_SEPARATOR . basename($oldProofFile);
            if (is_file($oldPath)) {
                @unlink($oldPath);
            }
        }

        // Log status update
        $auditDetails = 'Status updated to ' . $newStatus . ($uploadSha256 ? ' (proof sha256: ' . substr($uploadSha256, 0, 16) . '...)' : '');
        logAuditEvent($pdo, 'parcel.status_updated', $riderId, (string)$parcel['tracking_number'], $auditDetails);

        $success = 'Delivery status successfully updated to ' . $newStatus . '!';

        // Refresh parcel details
        $refreshStmt = $pdo->prepare(
            'SELECT id, tracking_number, assigned_rider_id, recipient_name, recipient_phone,
                    recipient_address, parcel_weight, current_status, proof_photo
             FROM parcels
             WHERE id = :id AND assigned_rider_id = :rider_id
             LIMIT 1'
        );
        $refreshStmt->execute([':id' => (int)$parcel['id'], ':rider_id' => $riderId]);
        $parcel = $refreshStmt->fetch() ?: $parcel;
    } catch (InvalidArgumentException | RuntimeException $e) {
        // Roll back transaction if needed
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        // Remove newly uploaded photo
        if ($newUploadedPath !== null && is_file($newUploadedPath)) {
            @unlink($newUploadedPath);
        }
        $formError = $e->getMessage();
    } catch (PDOException $e) {
        // Handle database errors
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        if ($newUploadedPath !== null && is_file($newUploadedPath)) {
            @unlink($newUploadedPath);
        }
        error_log('[ParcelTrack Update Status DB Error] ' . $e->getMessage());
        http_response_code(500);
        $formError = 'Unable to update delivery status right now due to a system error. Please try again.';
    } catch (Throwable $e) {
        // Handle unexpected errors
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        if ($newUploadedPath !== null && is_file($newUploadedPath)) {
            @unlink($newUploadedPath);
        }
        error_log('[ParcelTrack Update Status Unexpected Error] ' . $e->getMessage());
        http_response_code(500);
        $formError = 'An unexpected error occurred. Please try again.';
    }
}

// Get parcel status history
if ($parcel !== null) {
    try {
        $histListStmt = $pdo->prepare(
            'SELECT status, notes, created_at
             FROM parcel_status_history
             WHERE parcel_id = :parcel_id
             ORDER BY created_at DESC'
        );
        $histListStmt->execute([':parcel_id' => (int)$parcel['id']]);
        $historyRows = $histListStmt->fetchAll();
    } catch (PDOException $e) {
        error_log('[ParcelTrack Update Status History Error] ' . $e->getMessage());
    }
}

// Include header
include __DIR__ . '/../header.php';
?>

<div style="max-width: 700px; margin: 1rem auto;">
    <div class="card">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem;">
            <h2 class="card-title" style="margin-bottom: 0; border: none;">Update Delivery Status</h2>
            <a href="rider_parcels.php" class="btn btn-secondary btn-sm">&larr; Back to List</a>
        </div>

        <!-- Display access error -->
        <?php if ($accessError !== ''): ?>
            <div class="alert alert-danger"><?php echo e($accessError); ?></div>
        <?php elseif ($parcel !== null): ?>

            <!-- Display form error -->
            <?php if ($formError !== ''): ?>
                <div class="alert alert-danger"><?php echo e($formError); ?></div>
            <?php endif; ?>

            <!-- Display success message -->
            <?php if ($success !== ''): ?>
                <div class="alert alert-success"><?php echo e($success); ?></div>
            <?php endif; ?>

            <!-- Display parcel details with escaped output -->
            <div style="background: #f8fafc; border: 1px solid var(--border); border-radius: 8px; padding: 1rem; margin-bottom: 1.5rem;">
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 0.5rem; font-size: 0.9rem;">
                    <p><strong>Tracking #:</strong> <?php echo e($parcel['tracking_number']); ?></p>
                    <p><strong>Current Status:</strong> <span class="badge badge-assigned"><?php echo e($parcel['current_status']); ?></span></p>
                    <p><strong>Recipient:</strong> <?php echo e($parcel['recipient_name']); ?></p>
                    <p><strong>Phone:</strong> <?php echo e($parcel['recipient_phone']); ?></p>
                    <p style="grid-column: span 2;"><strong>Address:</strong> <?php echo e($parcel['recipient_address']); ?></p>
                </div>

                <?php if (isValidStoredProofFilename($parcel['proof_photo'])): ?>
                    <div style="margin-top: 1rem; border-top: 1px solid var(--border); padding-top: 0.8rem;">
                        <strong>Current Proof Photo:</strong><br>
                        <!-- Display proof photo securely -->
                        <img src="view_proof.php?parcel_id=<?php echo (int)$parcel['id']; ?>"
                             alt="Proof of delivery"
                             style="max-width: 220px; border-radius: 4px; margin-top: 0.5rem; border: 1px solid var(--border);">
                    </div>
                <?php endif; ?>
            </div>

            <!-- Status update form -->
            <form action="update_status.php?parcel_id=<?php echo (int)$parcel['id']; ?>" method="POST" enctype="multipart/form-data">
                <!-- CSRF token -->
                <input type="hidden" name="csrf_token" value="<?php echo e(csrf_token()); ?>">

                <!-- Select delivery status -->
                <div class="form-group">
                    <label for="status">Select New Status</label>
                    <select id="status" name="status" class="form-control" required>
                        <option value="Out for Delivery" <?php echo $parcel['current_status'] === 'Out for Delivery' ? 'selected' : ''; ?>>Out for Delivery</option>
                        <option value="Delivered" <?php echo $parcel['current_status'] === 'Delivered' ? 'selected' : ''; ?>>Delivered</option>
                        <option value="Failed" <?php echo $parcel['current_status'] === 'Failed' ? 'selected' : ''; ?>>Failed (Delivery Unsuccessful)</option>
                    </select>
                </div>

                <!-- Upload proof photo -->
                <div class="form-group">
                    <label for="proof_photo">Proof-of-Delivery Photo (JPG or PNG, max 2 MB)</label>
                    <input type="file" id="proof_photo" name="proof_photo" class="form-control" accept=".jpg,.jpeg,.png,image/jpeg,image/png">
                    <small style="color: var(--text-muted); font-size: 0.8rem;">
                        Required for Delivered or Failed outcomes. Stored securely outside web root.
                    </small>
                </div>

                <!-- Enter delivery notes -->
                <div class="form-group">
                    <label for="notes">Delivery Remarks / Notes</label>
                    <input type="text" id="notes" name="notes" class="form-control" maxlength="255"
                           placeholder="e.g. Handed to recipient / Received by neighbor / Gate locked">
                </div>

                <button type="submit" class="btn btn-primary" style="width: 100%;">Save Status Update</button>
            </form>
        <?php endif; ?>
    </div>

    <?php if ($parcel !== null): ?>
        <!-- Display status history -->
        <div class="card">
            <h3 class="card-title">Status Progression History</h3>
            <div class="table-responsive">
                <table class="table">
                    <thead>
                        <tr>
                            <th>Status</th>
                            <th>Notes</th>
                            <th>Date &amp; Time</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php if (count($historyRows) > 0): ?>
                            <?php foreach ($historyRows as $h): ?>
                                <tr>
                                    <td><strong><?php echo e($h['status']); ?></strong></td>
                                    <td><?php echo !empty($h['notes']) ? e($h['notes']) : '-'; ?></td>
                                    <td><?php echo e(date('d M Y, h:i A', strtotime((string)$h['created_at']))); ?></td>
                                </tr>
                            <?php endforeach; ?>
                        <?php else: ?>
                            <tr><td colspan="3">No status history found.</td></tr>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php endif; ?>
</div>

<!-- Include footer -->
<?php include __DIR__ . '/../footer.php'; ?>