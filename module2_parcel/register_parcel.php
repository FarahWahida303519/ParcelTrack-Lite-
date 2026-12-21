<?php
/**
 * SECURITY: Enforces Seller role, session-owned seller ID, CSRF, validated input, prepared SQL and atomic parcel/history writes.
 * Module 2: Secure Parcel Registration 
 */

require_once __DIR__ . '/../db/db.php';
require_once __DIR__ . '/module2_helpers.php';
$pdo = $GLOBALS['pdo'];

// ============================================================================
//  Server-Side Role Verification
// Only active 'seller' accounts may register parcels.
// Non-sellers (Rider/Admin) receive HTTP 403 Forbidden + audit log entry.
// ============================================================================
requireRole($pdo, '../module1_user/login.php', 'seller');// SECURITY: Enforce role-based access control for sellers only

$error = '';
$successTracking = '';

// Sticky input variables (re-populated safely with e() if validation fails)
$nameInput    = '';
$phoneInput   = '';
$addressInput = '';
$weightInput  = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Always read seller_id from authenticated server session, NEVER from $_POST (Slide 73)
    $sellerId     = (int)$_SESSION['user_id'];
    $nameInput    = trim((string)($_POST['recipient_name'] ?? ''));
    $phoneInput   = trim((string)($_POST['recipient_phone'] ?? ''));
    $addressInput = trim((string)($_POST['recipient_address'] ?? ''));
    $weightInput  = trim((string)($_POST['parcel_weight'] ?? ''));

    try {
        // Exception Handler : Verify CSRF token before processing state change
        verify_csrf($_POST['csrf_token'] ?? null);

        // Exception Handler : Strict server-side validation
        // Catches invalid phone format, negative/non-numeric weight, and overlong name/address
        $recipientName    = validateRecipientName($nameInput);
        $recipientPhone   = validateRecipientPhone($phoneInput);
        $recipientAddress = validateRecipientAddress($addressInput);
        $parcelWeight     = validateParcelWeight($weightInput);

        //  Cryptographically random tracking number
        $generatedTracking = generateSecureTrackingNumber($pdo);

        //  Both parcel + initial history must succeed together
        // or roll back cleanly if either query fails.
        $pdo->beginTransaction();

        //  Parameterised INSERT into parcels
        $parcelStmt = $pdo->prepare(
            "INSERT INTO parcels
                (tracking_number, seller_id, recipient_name, recipient_phone, recipient_address, parcel_weight, current_status)
             VALUES
                (:tracking_number, :seller_id, :recipient_name, :recipient_phone, :recipient_address, :parcel_weight, 'Registered')"
        );
        $parcelStmt->execute([
            ':tracking_number'   => $generatedTracking,
            ':seller_id'         => $sellerId,
            ':recipient_name'    => $recipientName,
            ':recipient_phone'   => $recipientPhone,
            ':recipient_address' => $recipientAddress,
            ':parcel_weight'     => $parcelWeight,
        ]);

        $parcelId = (int)$pdo->lastInsertId();

        // Data Handling: Record initial 'Registered' status in parcel_status_history
        $historyStmt = $pdo->prepare(
            "INSERT INTO parcel_status_history (parcel_id, status, changed_by_user_id, notes)
             VALUES (:parcel_id, 'Registered', :changed_by_user_id, :notes)"
        );
        $historyStmt->execute([
            ':parcel_id'          => $parcelId,
            ':changed_by_user_id' => $sellerId,
            ':notes'              => 'Parcel registered by seller',
        ]);

        $pdo->commit();

        //  Log parcel creation using tracking number ONLY (never log full address/phone)
        logAuditEvent($pdo, 'parcel.registered', $sellerId, $generatedTracking, 'Seller registered new parcel');

        $successTracking = $generatedTracking;

        // Clear sticky form values after successful registration
        $nameInput = $phoneInput = $addressInput = $weightInput = '';
    // SECURITY: Catch PDOException before RuntimeException (its parent) so SQL details stay in server logs.
    } catch (PDOException $e) {
        // Exception Handler 4 (A10:2025): Database failure -> roll back, log privately, show generic error
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('[ParcelTrack Register Parcel DB Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'Unable to register parcel right now due to a system error. Please try again.';
    } catch (InvalidArgumentException | RuntimeException $e) {
        // Exception Handler 3: Safe validation / CSRF exceptions -> show clean message, roll back if needed
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        $error = $e->getMessage();
    } catch (Throwable $e) {
        // Exception Handler: Catch-all fail closed
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('[ParcelTrack Register Parcel Unexpected Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'An unexpected error occurred. Please try again.';
    }
}

include __DIR__ . '/../header.php';
?>

<div class="card" style="max-width: 650px; margin: 1rem auto;">
    <h2 class="card-title">Register New Parcel</h2>

    <?php if ($error !== ''): ?>
    <!-- Escaped with e() to prevent Reflected XSS  -->
    <div class="alert alert-danger"><?php echo e($error); ?></div>
    <?php endif; ?>

    <?php if ($successTracking !== ''): ?>
    <div class="alert alert-success">
        Parcel registered successfully! Tracking Number:
        <strong><?php echo e($successTracking); ?></strong>
    </div>
    <?php endif; ?>

    <form action="register_parcel.php" method="POST" autocomplete="off">
        <!-- CSRF Protection Token  -->
        <input type="hidden" name="csrf_token" value="<?php echo e(csrf_token()); ?>">

        <div class="form-group">
            <label for="recipient_name">Recipient Name</label>
            <input type="text" id="recipient_name" name="recipient_name" class="form-control"
                placeholder="e.g. Demo Recipient" value="<?php echo e($nameInput); ?>" required>
            <small style="color: var(--text-muted); font-size: 0.8rem;">2–100 characters.</small>
        </div>

        <div class="form-group">
            <label for="recipient_phone">Recipient Phone Number</label>
            <input type="text" id="recipient_phone" name="recipient_phone" class="form-control"
                placeholder="e.g. 017-0001001" value="<?php echo e($phoneInput); ?>" required>
            <small style="color: var(--text-muted); font-size: 0.8rem;">Valid phone format (9–15 digits, e.g.
                017-0001001).</small>
        </div>

        <div class="form-group">
            <label for="recipient_address">Delivery Address</label>
            <textarea id="recipient_address" name="recipient_address" class="form-control"
                placeholder="Full street address, postcode, city, and state"
                required><?php echo e($addressInput); ?></textarea>
            <small style="color: var(--text-muted); font-size: 0.8rem;">5–300 characters (collected solely for delivery
                under PDPA 2010).</small>
        </div>

        <div class="form-group">
            <label for="parcel_weight">Parcel Weight (kg)</label>
            <!-- type="text" with inputmode="decimal" lets server-side validation catch negative/non-numeric test inputs cleanly -->
            <input type="text" inputmode="decimal" id="parcel_weight" name="parcel_weight" class="form-control"
                placeholder="e.g. 1.25" value="<?php echo e($weightInput); ?>" required>
            <small style="color: var(--text-muted); font-size: 0.8rem;">Must be a positive number between 0.01 and
                500.00 kg.</small>
        </div>

        <button type="submit" class="btn btn-primary" style="width: 100%;">Register Parcel &amp; Generate
            Tracking</button>
    </form>
</div>

<?php include __DIR__ . '/../footer.php'; ?>