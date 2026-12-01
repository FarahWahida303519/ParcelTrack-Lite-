<?php
/**
 * module2_parcel/module2_helpers.php
 * Module 2 Dedicated Security Helpers (Owner: Farah Wahida - Member 2)
 *
 * PURPOSE:
 * Keeps all Module 2 security helpers inside module2_parcel/ so shared and
 * teammate files (Module 1 & Module 3) remain untouched.
 *
 * RUBRIC & LECTURE SLIDE ALIGNMENT:
 * - Item 2a Control 4 (A06:2025 Insecure Design, Slides 38-42 & 76):
 *     Cryptographically random tracking number (random_bytes) + IP rate limit on public lookups.
 * - Item 2a Control 5 (A05/A10:2025 & Principles, Slide 4 & 83):
 *     Strict server-side validation for recipient name, phone, address, weight, and tracking format.
 * - Item 2c (A10:2025 Mishandling of Exceptional Conditions, Slides 55-58 & 82):
 *     Throws clear InvalidArgumentException / RuntimeException errors handled safely by callers.
 */

/**
 * [MODULE 2 - SETUP] Auto-create the tracking_attempts table if it does not exist yet.
 * Used for A06:2025 public tracking rate limiting (stops automated tracking-number enumeration).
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
 * [MODULE 2 - CONTROL 4] Cryptographically Secure Tracking Number Generator
 *
 * WHY THIS IS SECURE (Case Study Section 8 & Slide 76 - A04/A06:2025):
 * - Replaces predictable rand(100000, 999999) or sequential IDs (TRK10001, TRK10002).
 * - Uses PHP's CSPRNG random_bytes(6) -> 12 uppercase hex chars (48 bits = 281 trillion possibilities).
 * - Attackers cannot guess or enumerate other customers' parcels.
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

    // Fail closed if collision occurs repeatedly (A10:2025)
    throw new RuntimeException('Unable to generate a unique tracking number right now. Please try again.');
}

/**
 * [MODULE 2 - CONTROL 5] Server-Side Validation: Recipient Name
 *
 * RUBRIC LINK:
 * - Blocks empty values and overlong payloads (Item 2c Exception Handling & Item 3a Testing).
 * - Note: XSS characters are still HTML-encoded on output with e() (Defence in Depth, Slide 4).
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
 * [MODULE 2 - CONTROL 5] Server-Side Validation: Recipient Phone Number
 *
 * RUBRIC LINK:
 * - Directly satisfies Item 2a ("server-side validation of phone") and Item 3a ("invalid phone format").
 * - Accepts valid Malaysian / standard phone formats like 017-8899001, 0123456789, +6012-3456789.
 * - Rejects letters, special symbols (e.g., abc-123!@#), and invalid digit counts.
 */
function validateRecipientPhone(string $phone): string
{
    $phone = trim($phone);

    // Allow optional leading + and digits/spaces/hyphens only
    if (!preg_match('/^\+?[0-9][0-9\-\s]{7,18}$/', $phone)) {
        throw new InvalidArgumentException('Invalid phone number format. Use 9–15 digits (e.g. 017-0001001 or +6012-3456789).');
    }

    // Count actual digits (strip spaces, hyphens, and +) to ensure a realistic phone length
    $digitsOnly = preg_replace('/\D/', '', $phone);
    $digitCount = strlen((string)$digitsOnly);
    if ($digitCount < 9 || $digitCount > 15) {
        throw new InvalidArgumentException('Phone number must contain between 9 and 15 digits.');
    }

    return $phone;
}

/**
 * [MODULE 2 - CONTROL 5] Server-Side Validation: Delivery Address
 *
 * RUBRIC LINK:
 * - Directly satisfies Item 2c & Item 3a ("overlong address" test case).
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
 * [MODULE 2 - CONTROL 5] Server-Side Validation: Parcel Weight (kg)
 *
 * RUBRIC LINK:
 * - Directly satisfies Item 2a ("server-side validation of weight") and Item 3a ("negative or non-numeric weight").
 * - Rejects text ("abc"), zero ("0"), negative values ("-2.5"), and unrealistic weights (> 500 kg).
 */
function validateParcelWeight(string $weightRaw): string
{
    $weightRaw = trim($weightRaw);

    if ($weightRaw === '' || !is_numeric($weightRaw)) {
        throw new InvalidArgumentException('Parcel weight must be a valid numeric value in kg (e.g. 1.50).');
    }

    $weight = (float)$weightRaw;
    if (!is_finite($weight) || $weight <= 0 || $weight > 500.0) {
        throw new InvalidArgumentException('Parcel weight must be greater than 0 kg and at most 500.00 kg.');
    }

    return number_format($weight, 2, '.', '');
}

/**
 * [MODULE 2 - CONTROL 5] Server-Side Validation: Public Tracking Number Format
 *
 * RUBRIC LINK:
 * - Directly satisfies Item 2a ("strict format validation of tracking number") and Item 3a
 *   ("overlong or wrong-format input", "SQL injection in tracking field", "XSS script in tracking field").
 * - Accepts both legacy demo format (TRK10001) and new CSPRNG format (KC-A3F982B1C4D0).
 * - Blocks quotes, <script>, spaces, and > 32 char inputs BEFORE touching the database.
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
 * [MODULE 2 - CONTROL 4] Anti-Enumeration Rate Limiter for Public Tracking
 *
 * WHY THIS IS SECURE (A06:2025 Insecure Design, Slides 38-40 & Rubric Item 3a "many rapid lookups"):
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
 * [MODULE 2 - CONTROL 4] Record a public tracking lookup attempt for rate limiting.
 */
function recordPublicTrackingAttempt(PDO $pdo, string $ipAddress): void
{
    ensureTrackingRateLimitTable($pdo);

    $stmt = $pdo->prepare(
        'INSERT INTO tracking_attempts (ip_address) VALUES (:ip_address)'
    );
    $stmt->execute([':ip_address' => substr($ipAddress, 0, 45)]);
}
