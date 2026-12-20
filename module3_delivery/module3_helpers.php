<?php

// Get private upload directory
function getPrivateProofDirectory(): string
{
    $candidates = [];

    // Check environment upload directory
    $envDir = getenv('PARCELTRACK_UPLOAD_DIR');
    if (is_string($envDir) && trim($envDir) !== '') {
        $candidates[] = rtrim(trim($envDir), "/\\");
    }

    // Get project root directory
    $projectRoot = dirname(__DIR__);
    $probe = $projectRoot;

    // Find storage outside the web root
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

    // Use storage outside the project folder
    $candidates[] = dirname($projectRoot) . DIRECTORY_SEPARATOR . 'parceltrack_private_uploads';

    // Use system temporary directory as fallback
    $candidates[] = rtrim(sys_get_temp_dir(), "/\\") . DIRECTORY_SEPARATOR . 'parceltrack_private_uploads';

    // Find an available storage directory
    $targetDir = null;
    foreach ($candidates as $dir) {
        if (is_dir($dir) || @mkdir($dir, 0750, true)) {
            // Test directory write access
            $probeFile = $dir . DIRECTORY_SEPARATOR . '.probe_' . bin2hex(random_bytes(4));
            if (@file_put_contents($probeFile, 'ok') !== false) {
                @unlink($probeFile);
                $targetDir = $dir;
                break;
            }
        }
    }

    // Handle unavailable storage
    if ($targetDir === null) {
        throw new RuntimeException('Upload storage is currently unavailable. Please contact the administrator.');
    }

    // Defense-in-depth: Block direct web access
    $htaccessPath = $targetDir . DIRECTORY_SEPARATOR . '.htaccess';
    if (!file_exists($htaccessPath)) {
        @file_put_contents($htaccessPath, "Require all denied\nDeny from all\n");
    }

    return $targetDir;
}

// Module 3 - Control 4 & 5: Validate rider status (Item 3a)
function validateRiderStatus(string $status): string
{
    $allowed = ['Out for Delivery', 'Delivered', 'Failed'];

    // Reject invalid delivery status
    if (!in_array($status, $allowed, true)) {
        throw new InvalidArgumentException('Invalid delivery status selected.');
    }
    return $status;
}

// Module 3 : Validate dashboard status filter
function validateDashboardStatusFilter(string $status): string
{
    $allowed = ['Registered', 'Assigned', 'Out for Delivery', 'Delivered', 'Failed'];

    // Reject invalid status filter
    if ($status !== '' && !in_array($status, $allowed, true)) {
        throw new InvalidArgumentException('Invalid status filter selected.');
    }
    return $status;
}

// Module 3 : Validate delivery notes
function validateDeliveryNotes(string $notes): string
{
    $notes = trim($notes);
    $len = function_exists('mb_strlen') ? mb_strlen($notes, 'UTF-8') : strlen($notes);

    // Limit delivery notes to 255 characters
    if ($len > 255) {
        throw new InvalidArgumentException('Delivery notes must be 255 characters or fewer.');
    }
    return $notes;
}

/**
 * Module 3 : Secure proof photo upload.
 * Accepts JPG or PNG files up to 2 MB 
 *
 * @return array{filename: string, sha256: string, full_path: string}
 */
function processProofPhotoUpload(array $file): array
{
    $uploadErr = (int)($file['error'] ?? UPLOAD_ERR_NO_FILE);

    // Exception Handler: Handle file upload errors
    if ($uploadErr !== UPLOAD_ERR_OK) {
        if ($uploadErr === UPLOAD_ERR_INI_SIZE || $uploadErr === UPLOAD_ERR_FORM_SIZE) {
            throw new InvalidArgumentException('Proof photo is too large. Maximum allowed size is 2 MB.');
        }
        if ($uploadErr === UPLOAD_ERR_PARTIAL || $uploadErr === UPLOAD_ERR_NO_TMP_DIR || $uploadErr === UPLOAD_ERR_CANT_WRITE) {
            throw new RuntimeException('File upload failed due to a temporary server error. Please try again.');
        }
        throw new InvalidArgumentException('Please select a valid JPG or PNG proof-of-delivery photo.');
    }

    // Get uploaded file details
    $tmpPath = (string)($file['tmp_name'] ?? '');
    $size    = (int)($file['size'] ?? 0);

    // Validate upload source
    if ($tmpPath === '' || !is_uploaded_file($tmpPath)) {
        throw new RuntimeException('Invalid file upload source.');
    }

    // Validate file size (maximum 2 MB)
    $maxBytes = 2 * 1024 * 1024;
    if ($size <= 0) {
        throw new InvalidArgumentException('Uploaded photo file is empty.');
    }
    if ($size > $maxBytes) {
        throw new InvalidArgumentException('Proof photo exceeds the 2 MB maximum size limit.');
    }

    // Detect actual file MIME type
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $detectedMime = (string)$finfo->file($tmpPath);

    // Allow JPG and PNG files only
    $mimeToExt = [
        'image/jpeg' => 'jpg',
        'image/png'  => 'png',
    ];
    if (!isset($mimeToExt[$detectedMime])) {
        http_response_code(415); // Unsupported media type
        throw new InvalidArgumentException('Invalid file type. Only genuine JPG or PNG image files are allowed.');
    }

    // Validate image header and type
    $imageInfo = @getimagesize($tmpPath);
    if ($imageInfo === false || !in_array((int)$imageInfo[2], [IMAGETYPE_JPEG, IMAGETYPE_PNG], true)) {
        http_response_code(415);
        throw new InvalidArgumentException('Uploaded file is not a valid JPG or PNG image.');
    }

    // Generate SHA-256 hash for file integrity
    $sha256 = hash_file('sha256', $tmpPath);
    if ($sha256 === false) {
        throw new RuntimeException('Unable to verify uploaded file integrity.');
    }

    // Generate secure random filename
    $safeFilename = bin2hex(random_bytes(16)) . '.' . $mimeToExt[$detectedMime];
    $privateDir   = getPrivateProofDirectory();
    $destPath     = $privateDir . DIRECTORY_SEPARATOR . $safeFilename;

    // Move photo to private storage
    if (!move_uploaded_file($tmpPath, $destPath)) {
        throw new RuntimeException('Failed to store proof-of-delivery photo securely.');
    }

    // Set file permissions
    @chmod($destPath, 0640);

    // Return uploaded file details
    return [
        'filename'  => $safeFilename,
        'sha256'    => $sha256,
        'full_path' => $destPath,
    ];
}

// Module 3 : Validate filename to prevent path traversal
function isValidStoredProofFilename(?string $filename): bool
{
    // Reject empty or invalid filename
    if (!is_string($filename) || $filename === '') {
        return false;
    }

    // Check allowed filename format
    return preg_match('/^[a-f0-9]{32}\.(jpg|png)$/', $filename) === 1;
}