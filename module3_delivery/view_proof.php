<?php
/**
 * module3_delivery/view_proof.php
 * Module 3: Authorised Private Proof-of-Delivery Photo Viewer (Owner: Member 3)
 *
 * RUBRIC & LECTURE SLIDE ALIGNMENT:
 * - Lecture Slide 14 (A02:2025 PHP Notes):
 *     "store evidence outside the web root and serve it through an authorised download.php"
 * - Item 2a Control 1 & 2 (A01:2025 Access Control & Anti-IDOR, Slides 6-9):
 *     Only Admin OR the assigned Rider for that specific parcel may view the proof photo.
 *     Sellers, Public guests, and unassigned Riders are blocked (HTTP 403 / 404).
 * - Item 2a Control 3 (A08:2025):
 *     Validates stored filename pattern (prevents path traversal), verifies file exists
 *     outside web root, re-checks real MIME with finfo, and sends nosniff header.
 * - Item 2c & A10:2025: Fails closed on invalid ID, missing file, or DB error.
 */

require_once __DIR__ . '/../db.php';
require_once __DIR__ . '/module3_helpers.php';
$pdo = $GLOBALS['pdo'];

// Only authenticated active Admin or Rider accounts may request proof photos
requireRole($pdo, '../module1_user/login.php', 'admin', 'rider');

$userId   = (int)$_SESSION['user_id'];
$userRole = (string)($_SESSION['role'] ?? '');

try {
    // Validate parcel_id strictly as positive integer
    $parcelId = filter_input(INPUT_GET, 'parcel_id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if (!$parcelId) {
        http_response_code(400);
        exit('Invalid request.');
    }

    // Parameterised lookup
    $stmt = $pdo->prepare(
        'SELECT id, assigned_rider_id, proof_photo FROM parcels WHERE id = :id LIMIT 1'
    );
    $stmt->execute([':id' => $parcelId]);
    $row = $stmt->fetch();

    // Ownership & role authorization (Slide 6: Admin OR assigned Rider only)
    $isAdmin         = ($userRole === 'admin');
    $isAssignedRider = ($userRole === 'rider' && $row && (int)$row['assigned_rider_id'] === $userId);

    if (!$row || (!$isAdmin && !$isAssignedRider)) {
        if ($row) {
            logAuditEvent(
                $pdo,
                'parcel.proof_idor_denied',
                $userId,
                'parcel_id:' . $parcelId,
                'Blocked unauthorized proof photo access by role: ' . $userRole
            );
        }
        http_response_code(404);
        exit('Proof photo not found.');
    }

    $filename = $row['proof_photo'] ?? '';
    if (!isValidStoredProofFilename($filename)) {
        http_response_code(404);
        exit('Proof photo not found.');
    }

    // Build path inside private directory outside web root (safe basename check)
    $safeBase = basename($filename);
    $fullPath = getPrivateProofDirectory() . DIRECTORY_SEPARATOR . $safeBase;

    if (!is_file($fullPath) || !is_readable($fullPath)) {
        http_response_code(404);
        exit('Proof photo not found.');
    }

    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mime  = (string)$finfo->file($fullPath);
    if (!in_array($mime, ['image/jpeg', 'image/png'], true)) {
        http_response_code(415);
        exit('Unsupported media type.');
    }

    header('Content-Type: ' . $mime);
    header('Content-Length: ' . (string)filesize($fullPath));
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: private, no-store, max-age=0');
    header('Content-Disposition: inline; filename="' . $safeBase . '"');

    readfile($fullPath);
    exit;
} catch (Throwable $e) {
    error_log('[ParcelTrack View Proof Error] ' . $e->getMessage());
    http_response_code(500);
    exit('Unable to load proof photo.');
}
