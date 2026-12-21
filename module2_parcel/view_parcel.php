<?php
/**
 * SECURITY: Requires an active Seller, validates the parcel ID and checks ownership before rendering escaped data.
 * Module 2: Secure Single-Parcel View with Anti-IDOR Enforcement (Owner: Farah Wahida - Member 2)
 *
 */

require_once __DIR__ . '/../db/db.php';
$pdo = $GLOBALS['pdo'];

//  Must be an authenticated active Seller
requireRole($pdo, '../module1_user/login.php', 'seller');

$sellerId = (int)$_SESSION['user_id'];
$error = '';
$parcel = null;
$historyRecords = [];

try {
    // Exception Handler : Strictly validate ?id= as a positive integer (blocks SQLi / non-numeric IDs)
    $parcelId = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if ($parcelId === false || $parcelId === null) {
        http_response_code(400);
        throw new InvalidArgumentException('Invalid parcel reference provided.');
    }

    //  Fetch parcel record via parameterised query
    $stmt = $pdo->prepare(
        'SELECT id, tracking_number, seller_id, recipient_name, recipient_phone,
                recipient_address, parcel_weight, current_status, created_at
         FROM parcels
         WHERE id = :id
         LIMIT 1'
    );
    $stmt->execute([':id' => $parcelId]);
    $row = $stmt->fetch();

    // ========================================================================
    // A login session only proves WHO the user is, NOT what records they own.
    // ========================================================================
    $isOwner = $row && ((int)$row['seller_id'] === $sellerId);

    if (!$row || !$isOwner) {
        if ($row && !$isOwner) {
            // Log horizontal privilege escalation (IDOR) attempt
            logAuditEvent(
                $pdo,
                'parcel.idor_denied',
                $sellerId,
                'parcel_id:' . $parcelId,
                'Blocked Seller from viewing another seller parcel'
            );
        }

        // Return HTTP 404 so attackers cannot enumerate which parcel IDs exist
        http_response_code(404);
        throw new RuntimeException('Parcel record not found.');
    }

    $parcel = $row;

    // Fetch status progression history for this owned parcel
    $histStmt = $pdo->prepare(
        'SELECT status, notes, created_at
         FROM parcel_status_history
         WHERE parcel_id = :parcel_id
         ORDER BY created_at ASC'
    );
    $histStmt->execute([':parcel_id' => $parcelId]);
    $historyRecords = $histStmt->fetchAll();
// SECURITY: Catch PDOException before RuntimeException (its parent) so SQL details stay in server logs.
} catch (PDOException $e) {
    // Exception Handler : Log DB errors privately, show generic message
    error_log('[ParcelTrack View Parcel DB Error] ' . $e->getMessage());
    http_response_code(500);
    $error = 'Unable to load parcel details right now. Please try again later.';
} catch (InvalidArgumentException | RuntimeException $e) {
    // Exception Handler: Safe 400/404 validation & access control messages
    $error = $e->getMessage();
} catch (Throwable $e) {
    // Exception Handler : Fail closed
    error_log('[ParcelTrack View Parcel Unexpected Error] ' . $e->getMessage());
    http_response_code(500);
    $error = 'An unexpected error occurred.';
}

include __DIR__ . '/../header.php';
?>

<div style="max-width: 720px; margin: 1rem auto;">
    <div class="card">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem;">
            <h2 class="card-title" style="margin-bottom: 0; border: none;">Parcel Details</h2>
            <a href="my_parcels.php" class="btn btn-secondary btn-sm">&larr; Back to My Parcels</a>
        </div>

        <?php if ($error !== ''): ?>
        <div class="alert alert-danger"><?php echo e($error); ?></div>
        <?php elseif ($parcel !== null): ?>
        <div
            style="background: #f8fafc; border: 1px solid var(--border); border-radius: 8px; padding: 1.2rem; margin-bottom: 1.5rem;">
            <div
                style="display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 0.8rem; font-size: 0.95rem;">
                <p><strong>Tracking #:</strong> <?php echo e($parcel['tracking_number']); ?></p>
                <p><strong>Status:</strong> <span
                        class="badge badge-assigned"><?php echo e($parcel['current_status']); ?></span></p>
                <p><strong>Recipient Name:</strong> <?php echo e($parcel['recipient_name']); ?></p>
                <p><strong>Phone:</strong> <?php echo e($parcel['recipient_phone']); ?></p>
                <p><strong>Weight:</strong> <?php echo e((string)$parcel['parcel_weight']); ?> kg</p>
                <p><strong>Created:</strong>
                    <?php echo e(date('d M Y, h:i A', strtotime((string)$parcel['created_at']))); ?></p>
                <p style="grid-column: 1 / -1;"><strong>Delivery Address:</strong>
                    <?php echo e($parcel['recipient_address']); ?></p>
            </div>
        </div>

        <h3 class="card-title">Status History</h3>
        <?php if (count($historyRecords) > 0): ?>
        <div style="border-left: 3px solid var(--secondary); padding-left: 1.2rem; margin-left: 0.5rem;">
            <?php foreach ($historyRecords as $hist): ?>
            <div style="margin-bottom: 1rem;">
                <div style="font-weight: 600; color: var(--dark);"><?php echo e($hist['status']); ?></div>
                <div style="font-size: 0.85rem; color: var(--text-muted);">
                    <?php echo e(date('d M Y, h:i A', strtotime((string)$hist['created_at']))); ?>
                </div>
                <?php if (!empty($hist['notes'])): ?>
                <div style="font-size: 0.85rem; color: #475569; margin-top: 0.2rem;">
                    <?php echo e($hist['notes']); ?>
                </div>
                <?php endif; ?>
            </div>
            <?php endforeach; ?>
        </div>
        <?php else: ?>
        <p style="color: var(--text-muted);">No status history recorded yet.</p>
        <?php endif; ?>
        <?php endif; ?>
    </div>
</div>

<?php include __DIR__ . '/../footer.php'; ?>