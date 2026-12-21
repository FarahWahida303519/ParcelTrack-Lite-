<?php


// Database connection and helper functions
require_once __DIR__ . '/../db/db.php';
require_once __DIR__ . '/module3_helpers.php';
$pdo = $GLOBALS['pdo'];

// Allow admin and rider access only
requireRole($pdo, '../module1_user/login.php', 'admin', 'rider');

// Get user ID and role from session
$userId   = (int)$_SESSION['user_id'];
$userRole = (string)($_SESSION['role'] ?? '');

try {
    // Validate parcel ID
    $parcelId = filter_input(INPUT_GET, 'parcel_id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if (!$parcelId) {
        http_response_code(400);
        exit('Invalid request.');
    }

    // Get parcel details using prepared statement
    $stmt = $pdo->prepare(
        'SELECT id, assigned_rider_id, proof_photo FROM parcels WHERE id = :id LIMIT 1'
    );
    $stmt->execute([':id' => $parcelId]);
    $row = $stmt->fetch();

    // Check user role and parcel ownership
    $isAdmin         = ($userRole === 'admin');
    $isAssignedRider = ($userRole === 'rider' && $row && (int)$row['assigned_rider_id'] === $userId);

    // Block unauthorized access
    if (!$row || (!$isAdmin && !$isAssignedRider)) {
        if ($row) {
            // Log unauthorized access attempt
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

    // Validate proof photo filename
    $filename = $row['proof_photo'] ?? '';
    if (!isValidStoredProofFilename($filename)) {
        http_response_code(404);
        exit('Proof photo not found.');
    }

    // Get file path from private storage
    $safeBase = basename($filename);
    $fullPath = getPrivateProofDirectory() . DIRECTORY_SEPARATOR . $safeBase;

    // Check if the file exists and is readable
    if (!is_file($fullPath) || !is_readable($fullPath)) {
        http_response_code(404);
        exit('Proof photo not found.');
    }

    // Validate image MIME type
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mime  = (string)$finfo->file($fullPath);
    if (!in_array($mime, ['image/jpeg', 'image/png'], true)) {
        http_response_code(415);
        exit('Unsupported media type.');
    }

    // Set secure response headers
    header('Content-Type: ' . $mime);
    header('Content-Length: ' . (string)filesize($fullPath));
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: private, no-store, max-age=0');
    header('Content-Disposition: inline; filename="' . $safeBase . '"');

    // Display proof photo
    readfile($fullPath);
    exit;
} catch (Throwable $e) {
    // Handle unexpected errors
    error_log('[ParcelTrack View Proof Error] ' . $e->getMessage());
    http_response_code(500);
    exit('Unable to load proof photo.');
}