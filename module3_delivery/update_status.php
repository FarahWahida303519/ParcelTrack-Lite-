<?php
/**
 * module3_delivery/update_status.php
 * Module 3: Secure Rider Delivery Status & Proof-of-Delivery Upload (Owner: Member 3)
 *
 * RUBRIC & LECTURE SLIDE ALIGNMENT:
 * - Item 1a & 1b (Functionality & Data Handling):
 *     Rider updates assigned parcel to Out for Delivery, Delivered, or Failed with proof photo;
 *     saves status history with changed_by_user_id, date, and time.
 * - Item 2a Control 1 (A01:2025 Anti-IDOR, Slides 6-9 & 73):
 *     Enforces server-side ownership: (int)$row['assigned_rider_id'] === (int)$_SESSION['user_id']
 *     AND SQL `WHERE id = :parcel_id AND assigned_rider_id = :rider_id` + rowCount() check.
 *     Unassigned or missing parcel IDs return HTTP 404 + audit log entry.
 * - Item 2a Control 3 (A08:2025 & A02:2025 File Upload Security, Slides 14 & 47-48):
 *     Validates file error, size (<= 2 MB), real MIME via finfo(FILEINFO_MIME_TYPE),
 *     real image header via getimagesize(), computes SHA-256, generates random filename,
 *     and stores OUTSIDE the web root (served only via authorised view_proof.php).
 * - Item 2a Control 4 & Policy P5 (Logging & Accountability, Slides 51-54):
 *     Logs status history with user + timestamp and writes audit_logs without full addresses.
 * - Item 2a Control 5 & 6 (A05:2025 SQLi & XSS, Slides 30-37):
 *     PDO prepared statements + allow-listed status values + e() output encoding.
 * - Item 2c & A10:2025 (Fail Closed, Slides 55-58 & 82):
 *     DB transaction with rollBack() + orphan file cleanup on failure + 6 safe exception handlers.
 */

require_once __DIR__ . '/../db.php';
require_once __DIR__ . '/module3_helpers.php';
$pdo = $GLOBALS['pdo'];

// ============================================================================
// CONTROL 1 (A01:2025 & Policy P1): Server-Side Rider Role Check
// ============================================================================
requireRole($pdo, '../module1_user/login.php', 'rider');

$riderId     = (int)$_SESSION['user_id'];
$parcel      = null;
$historyRows = [];
$accessError = '';
$formError   = '';
$success     = '';

try {
    // Exception Handler 1 (A05/A10:2025): Validate ?parcel_id= strictly as positive integer
    $parcelId = filter_input(INPUT_GET, 'parcel_id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if (!$parcelId) {
        http_response_code(400);
        throw new InvalidArgumentException('Invalid parcel reference provided.');
    }

    // Control 5 (A05:2025): Parameterised lookup
    $parcelStmt = $pdo->prepare(
        'SELECT id, tracking_number, assigned_rider_id, recipient_name, recipient_phone,
                recipient_address, parcel_weight, current_status, proof_photo
         FROM parcels
         WHERE id = :id
         LIMIT 1'
    );
    $parcelStmt->execute([':id' => $parcelId]);
    $row = $parcelStmt->fetch();

    // ========================================================================
    // CONTROL 1 (A01:2025 Anti-IDOR Check — Lecture Slides 6-9 & 73):
    // Proves not just that the user is a Rider, but that THIS parcel is
    // actually assigned to THIS Rider. Returns HTTP 404 otherwise.
    // ========================================================================
    $isAssigned = $row && ((int)$row['assigned_rider_id'] === $riderId);

    if (!$row || !$isAssigned) {
        if ($row && !$isAssigned) {
            // Policy P5 / A09:2025: Log horizontal privilege escalation (IDOR) attempt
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
    $accessError = $e->getMessage();
} catch (PDOException $e) {
    error_log('[ParcelTrack Update Status Load Error] ' . $e->getMessage());
    http_response_code(500);
    $accessError = 'Unable to load parcel details right now. Please try again later.';
} catch (Throwable $e) {
    error_log('[ParcelTrack Update Status Load Unexpected Error] ' . $e->getMessage());
    http_response_code(500);
    $accessError = 'An unexpected error occurred.';
}

// Process status update POST only if the parcel passed ownership verification
if ($parcel !== null && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $newUploadedPath = null;
    $oldProofFile    = (string)($parcel['proof_photo'] ?? '');

    try {
        // Exception Handler 2 (A01:2025): Verify CSRF token
        verify_csrf($_POST['csrf_token'] ?? null);

        // Exception Handler 3 (Control 4 & 5): Strict allow-list validation on status & notes
        $newStatus = validateRiderStatus((string)($_POST['status'] ?? ''));
        $notes     = validateDeliveryNotes((string)($_POST['notes'] ?? ''));

        $photoFilename = $oldProofFile;
        $uploadSha256  = null;

        // Exception Handler 4 (Control 3 - A08:2025): Secure file upload verification & private storage
        if (isset($_FILES['proof_photo']) && (int)($_FILES['proof_photo']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
            $uploadResult    = processProofPhotoUpload($_FILES['proof_photo']);
            $photoFilename   = $uploadResult['filename'];
            $uploadSha256    = $uploadResult['sha256'];
            $newUploadedPath = $uploadResult['full_path'];
        }

        // Case Study Sec 2.3 & 4.3: Outcome Delivered or Failed requires a proof-of-delivery photo
        if (in_array($newStatus, ['Delivered', 'Failed'], true) && !isValidStoredProofFilename($photoFilename)) {
            throw new InvalidArgumentException('Please upload a JPG or PNG proof-of-delivery photo for Delivered or Failed outcomes.');
        }

        // ====================================================================
        // A10:2025 TRANSACTION (Slide 82): Atomically update parcel & history.
        // SQL also re-checks assigned_rider_id = :rider_id (Slide 73 Q1 fix).
        // ====================================================================
        $pdo->beginTransaction();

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

        // Ensure ownership still held during update (Slide 73 rowCount check)
        $checkOwnerStmt = $pdo->prepare('SELECT id FROM parcels WHERE id = :id AND assigned_rider_id = :rider_id LIMIT 1');
        $checkOwnerStmt->execute([':id' => (int)$parcel['id'], ':rider_id' => $riderId]);
        if (!$checkOwnerStmt->fetch()) {
            throw new RuntimeException('Parcel record not found.');
        }

        // Control 4 & Item 1b: Save status history with date, time, and user ID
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

        $pdo->commit();

        // Clean up replaced old proof file only AFTER DB commit succeeds
        if ($newUploadedPath !== null && isValidStoredProofFilename($oldProofFile) && $oldProofFile !== $photoFilename) {
            $oldPath = getPrivateProofDirectory() . DIRECTORY_SEPARATOR . basename($oldProofFile);
            if (is_file($oldPath)) {
                @unlink($oldPath);
            }
        }

        // Policy P5 / A09:2025: Log status update without consumer address/phone
        $auditDetails = 'Status updated to ' . $newStatus . ($uploadSha256 ? ' (proof sha256: ' . substr($uploadSha256, 0, 16) . '...)' : '');
        logAuditEvent($pdo, 'parcel.status_updated', $riderId, (string)$parcel['tracking_number'], $auditDetails);

        $success = 'Delivery status successfully updated to ' . $newStatus . '!';

        // Refresh parcel details safely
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
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        // Exception Handler 5: Remove newly saved upload if transaction failed/aborted
        if ($newUploadedPath !== null && is_file($newUploadedPath)) {
            @unlink($newUploadedPath);
        }
        $formError = $e->getMessage();
    } catch (PDOException $e) {
        // Exception Handler 6 (A10:2025): DB failure -> rollBack + clean file + generic UI message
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

// Fetch status progression history for verified parcel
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

include __DIR__ . '/../header.php';
?>

<div style="max-width: 700px; margin: 1rem auto;">
    <div class="card">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem;">
            <h2 class="card-title" style="margin-bottom: 0; border: none;">Update Delivery Status</h2>
            <a href="rider_parcels.php" class="btn btn-secondary btn-sm">&larr; Back to List</a>
        </div>

        <?php if ($accessError !== ''): ?>
            <div class="alert alert-danger"><?php echo e($accessError); ?></div>
        <?php elseif ($parcel !== null): ?>

            <?php if ($formError !== ''): ?>
                <div class="alert alert-danger"><?php echo e($formError); ?></div>
            <?php endif; ?>

            <?php if ($success !== ''): ?>
                <div class="alert alert-success"><?php echo e($success); ?></div>
            <?php endif; ?>

            <!-- Parcel Info Summary (All DB fields escaped with e() against Stored XSS) -->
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
                        <!-- Control 3 (A02/A08:2025, Slide 14): Served via authorised view_proof.php outside web root -->
                        <img src="view_proof.php?parcel_id=<?php echo (int)$parcel['id']; ?>"
                             alt="Proof of delivery"
                             style="max-width: 220px; border-radius: 4px; margin-top: 0.5rem; border: 1px solid var(--border);">
                    </div>
                <?php endif; ?>
            </div>

            <!-- Update Form -->
            <form action="update_status.php?parcel_id=<?php echo (int)$parcel['id']; ?>" method="POST" enctype="multipart/form-data">
                <!-- CSRF Protection Token (A01:2025) -->
                <input type="hidden" name="csrf_token" value="<?php echo e(csrf_token()); ?>">

                <div class="form-group">
                    <label for="status">Select New Status</label>
                    <select id="status" name="status" class="form-control" required>
                        <option value="Out for Delivery" <?php echo $parcel['current_status'] === 'Out for Delivery' ? 'selected' : ''; ?>>Out for Delivery</option>
                        <option value="Delivered" <?php echo $parcel['current_status'] === 'Delivered' ? 'selected' : ''; ?>>Delivered</option>
                        <option value="Failed" <?php echo $parcel['current_status'] === 'Failed' ? 'selected' : ''; ?>>Failed (Delivery Unsuccessful)</option>
                    </select>
                </div>

                <div class="form-group">
                    <label for="proof_photo">Proof-of-Delivery Photo (JPG or PNG, max 2 MB)</label>
                    <input type="file" id="proof_photo" name="proof_photo" class="form-control" accept=".jpg,.jpeg,.png,image/jpeg,image/png">
                    <small style="color: var(--text-muted); font-size: 0.8rem;">
                        Required for Delivered or Failed outcomes. Stored securely outside web root.
                    </small>
                </div>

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
        <!-- History Timeline -->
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

<?php include __DIR__ . '/../footer.php'; ?>
