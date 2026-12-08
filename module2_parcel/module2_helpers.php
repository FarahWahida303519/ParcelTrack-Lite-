<?php
/**
 * Module 2 security helpers: input validation, unpredictable tracking IDs and lookup rate limits.
 */

/**
 * Auto-create the tracking_attempts table if it does not exist yet.
 * Used for public tracking rate limiting (stops automated tracking-number enumeration).
 */
function ensureTrackingRateLimitTable(PDO $pdo): void
{
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS `tracking_attempts` (
            `id` INT AUTO_INCREMENT PRIMARY KEY,
            `ip_address` VARCHAR(45) NOT NULL,
            `attempted_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX `idx_tracking_ip_time` (`ip_address`, `attempted_at`)
        )
    ");
}

/**
 *  Cryptographically Secure Tracking Number Generator
 *
 * - Replaces predictable rand(100000, 999999) or sequential IDs (TRK10001, TRK10002).
 * - Uses PHP's CSPRNG random_bytes(6) -> 12 uppercase hex chars (48 bits = 281 trillion possibilities).
 * - Randomness makes guessing harder; rate limits provide an additional defence against enumeration.
 * - Verifies uniqueness in the database using a PDO prepared statement before returning.
 */
function generateSecureTrackingNumber(PDO $pdo): string
{
    $checkStmt = $pdo->prepare('SELECT id FROM parcels WHERE tracking_number = :tracking_number LIMIT 1');

    for ($attempt = 0; $attempt < 5; $attempt++) {
        // Generate 6 cryptographically random bytes -> 12 hex characters (e.g., KC-A3F982B1C4D0)
        $candidate = 'KC-' . strtoupper(bin2hex(random_bytes(6)));

        $checkStmt->execute([':tracking_number' => $candidate]);
        if (!$checkStmt->fetch()) {
            return $candidate;
        }
    }

    // Fail closed if collision occurs repeatedly 
    throw new RuntimeException('Unable to generate a unique tracking number right now. Please try again.');
}

/**
 * Server-Side Validation: Recipient Name
 *
 * - Blocks empty values and overlong payloads 
 * -  XSS characters are still HTML-encoded on output with e() (Defence in Depth, Slide 4).
 */
function validateRecipientName(string $name): string
{
    $name = trim($name);
    $len = function_exists('mb_strlen') ? mb_strlen($name, 'UTF-8') : strlen($name);

    if ($name === '' || $len < 2 || $len > 100) {
        throw new InvalidArgumentException('Recipient name must be between 2 and 100 characters.');
    }

    return $name;
}

/**
 *Server-Side Validation: Recipient Phone Number
 *
 * - Accepts valid Malaysian / standard phone formats like 017-8899001, 0123456789, +6012-3456789.
 * - Rejects letters, special symbols (abc-123!@#) and invalid digit counts.
 */
function validateRecipientPhone(string $phone): string
{
    if (function_exists('validatePhone')) {
        return validatePhone($phone);
    }

    $phone = trim($phone);

    // Allow optional leading + and digits/spaces/hyphens only
    if (!preg_match('/^\+?[0-9][0-9\-\s]{7,18}$/', $phone)) {
        throw new InvalidArgumentException('Invalid phone number format. Use 9–15 digits (e.g. 017-8899001 or +6012-3456789).');
    }

    // Count actual digits (strip spaces, hyphens and +) to ensure a realistic phone length
    $digitsOnly = preg_replace('/\D/', '', $phone);
    $digitCount = strlen((string)$digitsOnly);
    if ($digitCount < 9 || $digitCount > 15) {
        throw new InvalidArgumentException('Phone number must contain between 9 and 15 digits.');
    }

    return $phone;
}

/**
 * Server-Side Validation: Delivery Address
 *
 * - Prevents database truncation or denial-of-service from giant payloads.
 */
function validateRecipientAddress(string $address): string
{
    $address = trim($address);
    $len = function_exists('mb_strlen') ? mb_strlen($address, 'UTF-8') : strlen($address);

    if ($address === '' || $len < 5 || $len > 300) {
        throw new InvalidArgumentException('Delivery address must be between 5 and 300 characters.');
    }

    return $address;
}

/**
 * Server-Side Validation: Parcel Weight (kg)
 *
 * - Rejects text ("abc"), zero ("0"), negative values ("-2.5") and unrealistic weights (> 500 kg).
 */
function validateParcelWeight(string $weightRaw): string
{
    $weightRaw = trim($weightRaw);

    if ($weightRaw === '' || !is_numeric($weightRaw)) {
        throw new InvalidArgumentException('Parcel weight must be a valid numeric value in kg (e.g. 1.50).');
    }

    $weight = (float)$weightRaw;
    // SECURITY: Validate before rounding so a positive value such as 0.001 cannot be stored as 0.00.
    if (!is_finite($weight) || $weight < 0.01 || $weight > 500.0) {
        throw new InvalidArgumentException('Parcel weight must be between 0.01 and 500.00 kg.');
    }

    return number_format($weight, 2, '.', '');
}

/**
 * Server-Side Validation: Public Tracking Number Format
 *
 * - Accepts both legacy demo format (TRK10001) and new CSPRNG format (KC-A3F982B1C4D0).
 * - Blocks quotes, <script>, spaces and > 32 char inputs BEFORE touching the database.
 */
function validateTrackingNumberFormat(string $tracking): string
{
    $tracking = strtoupper(trim($tracking));

    if ($tracking === '' || strlen($tracking) > 32) {
        throw new InvalidArgumentException('Invalid tracking number format. Please check your tracking number and try again.');
    }

    if (!preg_match('/^(TRK[0-9]{4,12}|KC-[A-F0-9]{8,20})$/', $tracking)) {
        throw new InvalidArgumentException('Invalid tracking number format. Expected format like KC-A1B2C3D4E5F6 or TRK10001.');
    }

    return $tracking;
}

/**
 * Anti-Enumeration Rate Limiter for Public Tracking
 *
 * - Limits each IP address to maximum 10 tracking lookups within a 15-minute window.
 * - Stops automated scripts from brute-forcing or scraping tracking statuses.
 */
function isPublicTrackingRateLimited(PDO $pdo, string $ipAddress): bool
{
    ensureTrackingRateLimitTable($pdo);

    $stmt = $pdo->prepare(
        'SELECT COUNT(*) FROM tracking_attempts
         WHERE ip_address = :ip_address
           AND attempted_at > (NOW() - INTERVAL 15 MINUTE)'
    );
    $stmt->execute([':ip_address' => $ipAddress]);

    return ((int)$stmt->fetchColumn()) >= 10;
}

/**
 * Record a public tracking lookup attempt for rate limiting.
 */
function recordPublicTrackingAttempt(PDO $pdo, string $ipAddress): void
{
    ensureTrackingRateLimitTable($pdo);

    $stmt = $pdo->prepare(
        'INSERT INTO tracking_attempts (ip_address) VALUES (:ip_address)'
    );
    $stmt->execute([':ip_address' => substr($ipAddress, 0, 45)]);
}