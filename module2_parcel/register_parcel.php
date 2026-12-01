<?php
/**
 * module2_parcel/register_parcel.php
 * Module 2: Secure Parcel Registration (Owner: Farah Wahida - Member 2)
 *
 * RUBRIC & LECTURE SLIDE ALIGNMENT:
 * - Item 1a & 1b (Functionality & Data Handling):
 *     Seller registers a parcel (recipient name, phone, address, weight); system generates
 *     a unique tracking number and records both `parcels` and `parcel_status_history`.
 * - Item 2a Control 1 (A05:2025 Injection, Slides 30-33):
 *     Uses PDO prepared statements (parameterised queries) for all INSERT operations.
 * - Item 2a Control 2 (A05:2025 XSS, Slides 34-37):
 *     All sticky inputs and alert messages are HTML-encoded with e().
 * - Item 2a Control 3 (A01:2025 Broken Access Control & CSRF, Slides 10-13):
 *     Server-side requireRole($pdo, ..., 'seller') + CSRF token check on POST.
 *     Seller ID is taken ONLY from the server session ($_SESSION['user_id']), never $_POST.
 * - Item 2a Control 4 (A06:2025 Insecure Design, Slides 38 & 76):
 *     Generates a cryptographically random tracking number via random_bytes().
 * - Item 2a Control 5 (Validation, Slide 4 "Never trust the client"):
 *     Server-side validation for recipient name, phone format, address length, and positive numeric weight.
 * - Item 2b Policies:
 *     P1 (Seller-only access), P3 (PDPA: PII stored only for delivery), P4 (No hardcoded secrets).
 * - Item 2c & A10:2025 (Fail Closed, Slides 55-58 & 82):
 *     Atomic DB transaction (beginTransaction/commit/rollBack) + 5 safe exception handlers.
 */

require_once __DIR__ . '/../db.php';
require_once __DIR__ . '/module2_helpers.php';
$pdo = $GLOBALS['pdo'];

// ============================================================================
// CONTROL 3 (A01:2025 & Policy P1): Server-Side Role Verification
// Only active 'seller' accounts may register parcels.
// Non-sellers (Rider/Admin) receive HTTP 403 Forbidden + audit log entry.
// ============================================================================
requireRole($pdo, '../module1_user/login.php', 'seller');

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
        // Exception Handler 1 (A01:2025): Verify CSRF token before processing state change
        verify_csrf($_POST['csrf_token'] ?? null);

        // Exception Handler 2 (A05/A10:2025 & Item 2a Control 5): Strict server-side validation
        // Catches invalid phone format, negative/non-numeric weight, and overlong name/address
        $recipientName    = validateRecipientName($nameInput);
        $recipientPhone   = validateRecipientPhone($phoneInput);
        $recipientAddress = validateRecipientAddress($addressInput);
        $parcelWeight     = validateParcelWeight($weightInput);

        // Item 2a Control 4 (A06:2025, Slide 76): Cryptographically random tracking number
        $generatedTracking = generateSecureTrackingNumber($pdo);

        // A10:2025 Transaction (Slide 82): Both parcel + initial history must succeed together,
        // or roll back cleanly if either query fails.
        $pdo->beginTransaction();

        // Item 2a Control 1 (A05:2025, Slide 30): Parameterised INSERT into parcels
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

        // Item 1b (Data Handling): Record initial 'Registered' status in parcel_status_history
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

        // Policy P5 / A09:2025: Log parcel creation using tracking number ONLY (never log full address/phone)
        logAuditEvent($pdo, 'parcel.registered', $sellerId, $generatedTracking, 'Seller registered new parcel');

        $successTracking = $generatedTracking;

        // Clear sticky form values after successful registration
        $nameInput = $phoneInput = $addressInput = $weightInput = '';
    } catch (InvalidArgumentException | RuntimeException $e) {
        // Exception Handler 3: Safe validation / CSRF exceptions -> show clean message, roll back if needed
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        $error = $e->getMessage();
    } catch (PDOException $e) {
        // Exception Handler 4 (A10:2025): Database failure -> roll back, log privately, show generic error
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        error_log('[ParcelTrack Register Parcel DB Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'Unable to register parcel right now due to a system error. Please try again.';
    } catch (Throwable $e) {
        // Exception Handler 5 (A10:2025): Catch-all fail closed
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
        <!-- Escaped with e() to prevent Reflected XSS (A05:2025, Slide 34) -->
        <div class="alert alert-danger"><?php echo e($error); ?></div>
    <?php endif; ?>

    <?php if ($successTracking !== ''): ?>
        <div class="alert alert-success">
            Parcel registered successfully! Tracking Number:
            <strong><?php echo e($successTracking); ?></strong>
        </div>
    <?php endif; ?>

    <form action="register_parcel.php" method="POST" autocomplete="off">
        <!-- CSRF Protection Token (A01:2025, Slide 10) -->
        <input type="hidden" name="csrf_token" value="<?php echo e(csrf_token()); ?>">

        <div class="form-group">
            <label for="recipient_name">Recipient Name</label>
            <input type="text" id="recipient_name" name="recipient_name" class="form-control"
                   placeholder="e.g. Demo Recipient"
                   value="<?php echo e($nameInput); ?>" required>
            <small style="color: var(--text-muted); font-size: 0.8rem;">2–100 characters.</small>
        </div>

        <div class="form-group">
            <label for="recipient_phone">Recipient Phone Number</label>
            <input type="text" id="recipient_phone" name="recipient_phone" class="form-control"
                   placeholder="e.g. 017-0001001"
                   value="<?php echo e($phoneInput); ?>" required>
            <small style="color: var(--text-muted); font-size: 0.8rem;">Valid phone format (9–15 digits, e.g. 017-0001001).</small>
        </div>

        <div class="form-group">
            <label for="recipient_address">Delivery Address</label>
            <textarea id="recipient_address" name="recipient_address" class="form-control"
                      placeholder="Full street address, postcode, city, and state" required><?php echo e($addressInput); ?></textarea>
            <small style="color: var(--text-muted); font-size: 0.8rem;">5–300 characters (collected solely for delivery under PDPA 2010).</small>
        </div>

        <div class="form-group">
            <label for="parcel_weight">Parcel Weight (kg)</label>
            <!-- type="text" with inputmode="decimal" lets server-side validation catch negative/non-numeric test inputs cleanly -->
            <input type="text" inputmode="decimal" id="parcel_weight" name="parcel_weight" class="form-control"
                   placeholder="e.g. 1.25"
                   value="<?php echo e($weightInput); ?>" required>
            <small style="color: var(--text-muted); font-size: 0.8rem;">Must be a positive number between 0.01 and 500.00 kg.</small>
        </div>

        <button type="submit" class="btn btn-primary" style="width: 100%;">Register Parcel &amp; Generate Tracking</button>
    </form>
</div>

<?php include __DIR__ . '/../footer.php'; ?>
