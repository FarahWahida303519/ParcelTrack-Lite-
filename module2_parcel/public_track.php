<?php
/**
 * module2_parcel/public_track.php
 * Module 2: Secure Public Parcel Tracking (Owner: Farah Wahida - Member 2)
 *
 * RUBRIC & LECTURE SLIDE ALIGNMENT:
 * - Item 1a & 1b (Functionality & Data Handling):
 *     Unauthenticated page where any consumer enters a tracking number to view status history.
 * - Item 2a Control 1 (A05:2025 SQL Injection, Slides 30-33):
 *     Parameterised PDO prepared statements for both parcel lookup and history query.
 * - Item 2a Control 2 (A05:2025 Reflected XSS, Slides 34-37 & 77):
 *     Input field value and all displayed values are encoded with e(); errors never echo raw input.
 * - Item 2a Control 4 (A06:2025 Insecure Design, Slides 38-40):
 *     IP-based rate limiting on public lookups (max 10 requests per 15 mins -> HTTP 429)
 *     to stop automated tracking-number enumeration / scraping.
 * - Item 2a Control 5 (Input Validation, Slide 4):
 *     Strict tracking-number format & length validation (rejects SQLi, XSS, and overlong inputs).
 * - Item 2a Control 6 & Policy P3 (PDPA 2010 Privacy):
 *     NEVER queries or displays recipient name, phone number, or delivery address.
 *     Shows ONLY status, date, and time, plus a generic 'not found' message if absent.
 * - Item 2c & A10:2025 (Fail Closed, Slides 55-58):
 *     Safe exception handlers for rate limit, invalid format, missing record, and DB errors.
 */

require_once __DIR__ . '/../db.php';
require_once __DIR__ . '/module2_helpers.php';
$pdo = $GLOBALS['pdo'];

$rawInput       = (string)($_GET['tracking_number'] ?? '');
$trackingInput  = trim($rawInput);
$historyRecords = [];
$parcel         = null;
$error          = '';

if (isset($_GET['tracking_number'])) {
    $ip = getClientIp();

    try {
        // Exception Handler 1 (A06:2025, Slide 39): Rate limit check BEFORE database lookup
        if (isPublicTrackingRateLimited($pdo, $ip)) {
            logAuditEvent($pdo, 'tracking.rate_limited', null, null, 'Public tracking lookup rate limit exceeded');
            http_response_code(429);
            throw new RuntimeException('Too many tracking lookups. Please wait 15 minutes before trying again.');
        }

        // Record this lookup attempt for rate limiting (counts rapid guesses/enumeration)
        recordPublicTrackingAttempt($pdo, $ip);

        // Exception Handler 2 (Control 5): Strict tracking-number format & length validation
        // Rejects SQLi payloads, <script> tags, and >32-char overlong inputs immediately
        $validatedTracking = validateTrackingNumberFormat($trackingInput);

        // ====================================================================
        // CONTROL 1 (A05:2025) & CONTROL 6 (Policy P3 - PDPA 2010):
        // Parameterised query that selects ONLY id, tracking_number, current_status.
        // Recipient name, phone, and address are NEVER selected or exposed here.
        // ====================================================================
        $parcelStmt = $pdo->prepare(
            'SELECT id, tracking_number, current_status
             FROM parcels
             WHERE tracking_number = :tracking_number
             LIMIT 1'
        );
        $parcelStmt->execute([':tracking_number' => $validatedTracking]);
        $parcelRow = $parcelStmt->fetch();

        // Exception Handler 3: Generic 'not found' message (never reveals extra details or echoes raw input)
        if (!$parcelRow) {
            http_response_code(404);
            throw new RuntimeException('No parcel found for that tracking number.');
        }

        $parcel = $parcelRow;

        // ====================================================================
        // POLICY P3 / CASE STUDY SECTION 4.2:
        // "The page shows status, date and time only; it never shows the
        //  recipient's name, phone number or address."
        // We select strictly status and created_at (date & time).
        // ====================================================================
        $histStmt = $pdo->prepare(
            'SELECT status, created_at
             FROM parcel_status_history
             WHERE parcel_id = :parcel_id
             ORDER BY created_at ASC'
        );
        $histStmt->execute([':parcel_id' => (int)$parcel['id']]);
        $historyRecords = $histStmt->fetchAll();
    } catch (InvalidArgumentException $e) {
        http_response_code(400);
        $error = $e->getMessage();
    } catch (RuntimeException $e) {
        // Handles HTTP 429 rate-limit and HTTP 404 generic 'not found' safely
        $error = $e->getMessage();
    } catch (PDOException $e) {
        // Exception Handler 4 (A10:2025): Log SQL errors privately, show generic error
        error_log('[ParcelTrack Public Track DB Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'Unable to retrieve tracking information right now. Please try again later.';
    } catch (Throwable $e) {
        // Exception Handler 5 (A10:2025): Catch-all fail closed
        error_log('[ParcelTrack Public Track Unexpected Error] ' . $e->getMessage());
        http_response_code(500);
        $error = 'An unexpected error occurred. Please try again.';
    }
}

include __DIR__ . '/../header.php';
?>

<div style="max-width: 650px; margin: 1rem auto;">
    <div class="card">
        <h2 class="card-title" style="text-align: center;">Public Parcel Tracking</h2>
        <p style="text-align: center; color: var(--text-muted); font-size: 0.9rem; margin-bottom: 1.5rem;">
            Check real-time delivery status. (No login required)
        </p>

        <form action="public_track.php" method="GET" style="margin-bottom: 1.5rem;" autocomplete="off">
            <div style="display: flex; gap: 0.5rem;">
                <!-- Escaped with e() to prevent Reflected XSS (A05:2025, Slide 34) -->
                <input type="text" name="tracking_number" class="form-control"
                       placeholder="Enter tracking number (e.g. KC-A1B2C3D4E5F6 or TRK10001)"
                       value="<?php echo e($trackingInput); ?>" required>
                <button type="submit" class="btn btn-primary">Track</button>
            </div>
        </form>

        <?php if ($error !== ''): ?>
            <div class="alert alert-danger"><?php echo e($error); ?></div>
        <?php endif; ?>

        <?php if ($parcel !== null): ?>
            <?php
                $currStatus = (string)$parcel['current_status'];
                $statusClass = 'badge-registered';
                if ($currStatus === 'Assigned') $statusClass = 'badge-assigned';
                elseif ($currStatus === 'Out for Delivery') $statusClass = 'badge-out-for-delivery';
                elseif ($currStatus === 'Delivered') $statusClass = 'badge-delivered';
                elseif ($currStatus === 'Failed') $statusClass = 'badge-failed';
            ?>
            <div style="background: #f8fafc; border: 1px solid var(--border); border-radius: 8px; padding: 1.5rem; margin-top: 1rem;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem; border-bottom: 1px solid var(--border); padding-bottom: 0.5rem;">
                    <div>
                        <span style="font-size: 0.85rem; color: var(--text-muted);">Tracking Number:</span>
                        <h3 style="color: var(--primary);"><?php echo e($parcel['tracking_number']); ?></h3>
                    </div>
                    <div>
                        <span class="badge <?php echo e($statusClass); ?>" style="font-size: 0.85rem;">
                            <?php echo e($currStatus); ?>
                        </span>
                    </div>
                </div>

                <h4 style="margin-bottom: 1rem; color: var(--dark);">Tracking History (Status, Date &amp; Time Only)</h4>

                <div style="border-left: 3px solid var(--secondary); padding-left: 1.2rem; margin-left: 0.5rem;">
                    <?php foreach ($historyRecords as $hist): ?>
                        <div style="margin-bottom: 1.2rem; position: relative;">
                            <div style="font-weight: 600; color: var(--dark); font-size: 1rem;">
                                <?php echo e($hist['status']); ?>
                            </div>
                            <div style="font-size: 0.85rem; color: var(--text-muted);">
                                <?php echo e(date('d M Y, h:i A', strtotime((string)$hist['created_at']))); ?>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>

                <div style="margin-top: 1.5rem; padding: 0.8rem; background: #e0f2fe; border-radius: 6px; font-size: 0.8rem; color: #0369a1;">
                    <strong>Privacy Notice (PDPA 2010):</strong> Recipient names, phone numbers, and delivery addresses are strictly confidential and never displayed on public tracking.
                </div>
            </div>
        <?php endif; ?>
    </div>
</div>

<?php include __DIR__ . '/../footer.php'; ?>
