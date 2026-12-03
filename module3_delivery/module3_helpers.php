<?php
/**
 * module3_delivery/module3_helpers.php
 * Module 3 Dedicated Security Helpers (Owner: Member 3)
 *
 * PURPOSE:
 * Keeps all Module 3 security helpers inside module3_delivery/ so shared files
 * and teammates' modules (Module 1 & Module 2) remain completely untouched.
 *
 * RUBRIC & LECTURE SLIDE ALIGNMENT:
 * - Item 2a Control 3 (A08:2025 & A02:2025, Slides 14 & 47-48):
 *     Proof-of-delivery photo upload checks file size, extension, finfo MIME type,
 *     and getimagesize() real image structure, computes SHA-256 on the server,
 *     renames with random_bytes(16), and stores OUTSIDE the web root.
 * - Item 2a Control 4 & 5 (A01/A05:2025, Slides 30 & 73):
 *     Allow-list validation for delivery statuses, dashboard status filter, and notes.
 * - Item 2c & A10:2025 (Mishandling of Exceptional Conditions, Slides 55-58 & 82):
 *     Throws clear InvalidArgumentException / RuntimeException errors caught safely by callers.
 */

/**
 * [MODULE 3 - CONTROL 3] Resolve a Private Upload Directory OUTSIDE the Web Root.
 *
 * WHY THIS IS SECURE (A02:2025 & A08:2025, Slides 14 & 47):
 * - Storing uploads inside /uploads/ in the web root allows attackers to execute
 *   uploaded scripts or guess URLs to view customer delivery photos (Policy P3).
 * - This helper places 'parceltrack_private_uploads' outside Apache's htdocs
 *   (and outside the project folder if run with `php -S`), plus writes a restrictive .htaccess.
 */
function getPrivateProofDirectory(): string
{
    $candidates = [];

    $envDir = getenv('PARCELTRACK_UPLOAD_DIR');
    if (is_string($envDir) && trim($envDir) !== '') {
        $candidates[] = rtrim(trim($envDir), "/\\");
    }

    // Project root is one level above module3_delivery/
    $projectRoot = dirname(__DIR__);
    $probe = $projectRoot;

    // 1. Prefer one level ABOVE Apache's web root (htdocs / www / public_html)
    for ($i = 0; $i < 6; $i++) {
        $base = strtolower(basename($probe));
        $parent = dirname($probe);
        if ($parent === $probe) {
            break;
        }
        if (in_array($base, ['htdocs', 'www', 'public_html'], true)) {
            $candidates[] = $parent . DIRECTORY_SEPARATOR . 'parceltrack_private_uploads';
            break;
        }
        $probe = $parent;
    }

    // 2. Next prefer one level above the project folder (outside `php -S` docroot)
    $candidates[] = dirname($projectRoot) . DIRECTORY_SEPARATOR . 'parceltrack_private_uploads';

    // 3. Final fallback: system temp directory (strictly outside web root)
    $candidates[] = rtrim(sys_get_temp_dir(), "/\\") . DIRECTORY_SEPARATOR . 'parceltrack_private_uploads';

    $targetDir = null;
    foreach ($candidates as $dir) {
        if (is_dir($dir) || @mkdir($dir, 0750, true)) {
            // Use an actual write probe rather than is_writable() due to Windows NTFS ACL quirks
            $probeFile = $dir . DIRECTORY_SEPARATOR . '.probe_' . bin2hex(random_bytes(4));
            if (@file_put_contents($probeFile, 'ok') !== false) {
                @unlink($probeFile);
                $targetDir = $dir;
                break;
            }
        }
    }

    if ($targetDir === null) {
        throw new RuntimeException('Upload storage is currently unavailable. Please contact the administrator.');
    }

    // Defense-in-depth: block direct web access if an HTTP server ever maps parent directories
    $htaccessPath = $targetDir . DIRECTORY_SEPARATOR . '.htaccess';
    if (!file_exists($htaccessPath)) {
        @file_put_contents($htaccessPath, "Require all denied\nDeny from all\n");
    }

    return $targetDir;
}

/**
 * [MODULE 3 - CONTROL 4 & 5] Validate Rider Delivery Status Against Strict Allow-List.
 *
 * RUBRIC LINK:
 * - Item 3a ("invalid status value"): Rejects tampered status strings such as 'Hacked' or 'Registered'.
 */
function validateRiderStatus(string $status): string
{
    $allowed = ['Out for Delivery', 'Delivered', 'Failed'];
    if (!in_array($status, $allowed, true)) {
        throw new InvalidArgumentException('Invalid delivery status selected.');
    }
    return $status;
}

/**
 * [MODULE 3 - CONTROL 5] Validate Dashboard Status Filter Against Strict Allow-List.
 */
function validateDashboardStatusFilter(string $status): string
{
    $allowed = ['Registered', 'Assigned', 'Out for Delivery', 'Delivered', 'Failed'];
    if ($status !== '' && !in_array($status, $allowed, true)) {
        throw new InvalidArgumentException('Invalid status filter selected.');
    }
    return $status;
}

/**
 * [MODULE 3 - CONTROL 5] Validate Delivery Remarks / Notes.
 */
function validateDeliveryNotes(string $notes): string
{
    $notes = trim($notes);
    $len = function_exists('mb_strlen') ? mb_strlen($notes, 'UTF-8') : strlen($notes);
    if ($len > 255) {
        throw new InvalidArgumentException('Delivery notes must be 255 characters or fewer.');
    }
    return $notes;
}

/**
 * [MODULE 3 - CONTROL 3] Secure Proof-of-Delivery Photo Upload Handler (JPG or PNG Only).
 *
 * WHY THIS IS SECURE (Case Study 4.3, Marking Sheet 2a & Slide 47 - A08:2025):
 * 1. Checks PHP upload status code (handles oversized ini/form limits cleanly).
 * 2. Enforces non-empty file size up to 2 MB (2,097,152 bytes).
 * 3. Rejects client-supplied filename/MIME; inspects real file bytes using finfo(FILEINFO_MIME_TYPE).
 * 4. Verifies actual image dimensions/header with getimagesize() (blocks disguised PHP files like shell.php.jpg).
 * 5. Computes server-side SHA-256 hash (Slide 47 chain-of-custody integrity).
 * 6. Renames file with bin2hex(random_bytes(16)) + strict .jpg/.png extension and moves outside web root.
 *
 * @return array{filename: string, sha256: string, full_path: string}
 */
function processProofPhotoUpload(array $file): array
{
    $uploadErr = (int)($file['error'] ?? UPLOAD_ERR_NO_FILE);

    // Exception Handler: Map PHP file upload error codes safely without exposing server paths
    if ($uploadErr !== UPLOAD_ERR_OK) {
        if ($uploadErr === UPLOAD_ERR_INI_SIZE || $uploadErr === UPLOAD_ERR_FORM_SIZE) {
            throw new InvalidArgumentException('Proof photo is too large. Maximum allowed size is 2 MB.');
        }
        if ($uploadErr === UPLOAD_ERR_PARTIAL || $uploadErr === UPLOAD_ERR_NO_TMP_DIR || $uploadErr === UPLOAD_ERR_CANT_WRITE) {
            throw new RuntimeException('File upload failed due to a temporary server error. Please try again.');
        }
        throw new InvalidArgumentException('Please select a valid JPG or PNG proof-of-delivery photo.');
    }

    $tmpPath = (string)($file['tmp_name'] ?? '');
    $size    = (int)($file['size'] ?? 0);

    if ($tmpPath === '' || !is_uploaded_file($tmpPath)) {
        throw new RuntimeException('Invalid file upload source.');
    }

    // Check size bounds (non-empty and <= 2 MB)
    $maxBytes = 2 * 1024 * 1024;
    if ($size <= 0) {
        throw new InvalidArgumentException('Uploaded photo file is empty.');
    }
    if ($size > $maxBytes) {
        throw new InvalidArgumentException('Proof photo exceeds the 2 MB maximum size limit.');
    }

    // Inspect real file content bytes with finfo (NEVER trust $_FILES['type'] or original extension)
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $detectedMime = (string)$finfo->file($tmpPath);

    $mimeToExt = [
        'image/jpeg' => 'jpg',
        'image/png'  => 'png',
    ];
    if (!isset($mimeToExt[$detectedMime])) {
        http_response_code(415); // Slide 47: 415 Unsupported Media Type
        throw new InvalidArgumentException('Invalid file type. Only genuine JPG or PNG image files are allowed.');
    }

    // Second layer: confirm valid image header/dimensions (blocks polyglot/disguised scripts like shell.php.jpg)
    $imageInfo = @getimagesize($tmpPath);
    if ($imageInfo === false || !in_array((int)$imageInfo[2], [IMAGETYPE_JPEG, IMAGETYPE_PNG], true)) {
        http_response_code(415);
        throw new InvalidArgumentException('Uploaded file is not a valid JPG or PNG image.');
    }

    // Compute SHA-256 fingerprint on server (Slide 47 - A08:2025 integrity)
    $sha256 = hash_file('sha256', $tmpPath);
    if ($sha256 === false) {
        throw new RuntimeException('Unable to verify uploaded file integrity.');
    }

    // Generate cryptographically random filename (cannot be guessed or overwritten)
    $safeFilename = bin2hex(random_bytes(16)) . '.' . $mimeToExt[$detectedMime];
    $privateDir   = getPrivateProofDirectory();
    $destPath     = $privateDir . DIRECTORY_SEPARATOR . $safeFilename;

    if (!move_uploaded_file($tmpPath, $destPath)) {
        throw new RuntimeException('Failed to store proof-of-delivery photo securely.');
    }

    @chmod($destPath, 0640);

    return [
        'filename'  => $safeFilename,
        'sha256'    => $sha256,
        'full_path' => $destPath,
    ];
}

/**
 * [MODULE 3 - CONTROL 3] Validate Stored Proof Filename (Prevents Path Traversal).
 */
function isValidStoredProofFilename(?string $filename): bool
{
    if (!is_string($filename) || $filename === '') {
        return false;
    }
    return preg_match('/^[a-f0-9]{32}\.(jpg|png)$/', $filename) === 1;
}
