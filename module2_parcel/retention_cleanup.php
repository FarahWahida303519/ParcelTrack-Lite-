<?php
/**
 * Policy P3: anonymise recipient fields 12 months after the latest delivery.
 * SECURITY: CLI only; HTTP visitors must never be able to trigger maintenance.
 * Dry-run is the default. Only --apply changes data, in batches of 100 parcels.
 * This covers recipient fields and history notes, not Module 3 proof photos.
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

$arguments = array_slice($argv, 1);
if ($arguments !== [] && $arguments !== ['--apply']) {
    fwrite(STDERR, "Usage: php retention_cleanup.php [--apply]\n");
    exit(1);
}
$apply = $arguments === ['--apply'];

require_once __DIR__ . '/../db/db.php';
$pdo = $GLOBALS['pdo'];

// SECURITY: Use delivery history, never parcel creation time, for the retention clock.
// A recent re-delivery resets the clock; undelivered parcels are never eligible.
$eligibleSql = "FROM parcels p
    WHERE p.current_status = 'Delivered'
      AND (SELECT MAX(h.created_at) FROM parcel_status_history h
           WHERE h.parcel_id = p.id AND h.status = 'Delivered')
          <= DATE_SUB(NOW(), INTERVAL 12 MONTH)
      AND (p.recipient_name <> '[Anonymised]'
           OR p.recipient_phone <> '' OR p.recipient_address <> '[Anonymised]'
           OR EXISTS (SELECT 1 FROM parcel_status_history n
                      WHERE n.parcel_id = p.id AND n.notes IS NOT NULL))";

try {
    if (!$apply) {
        $count = (int)$pdo->query('SELECT COUNT(*) ' . $eligibleSql)->fetchColumn();
        echo "Dry run: {$count} eligible parcel(s). No data changed.\n";
        echo "Use --apply to anonymise up to 100 parcels per run.\n";
        exit;
    }

    $pdo->beginTransaction();
    // SECURITY: Lock each selected parcel against concurrent delivery/status updates.
    $ids = $pdo->query('SELECT p.id ' . $eligibleSql . ' ORDER BY p.id LIMIT 100 FOR UPDATE')
        ->fetchAll(PDO::FETCH_COLUMN);
    $anonymise = $pdo->prepare(
        "UPDATE parcels SET recipient_name = '[Anonymised]', recipient_phone = '',
         recipient_address = '[Anonymised]' WHERE id = :id"
    );
    $clearNotes = $pdo->prepare('UPDATE parcel_status_history SET notes = NULL WHERE parcel_id = :id');
    foreach ($ids as $id) {
        $anonymise->execute([':id' => (int)$id]);
        // SECURITY: Free-text notes may also contain personal data; keep status/time history only.
        $clearNotes->execute([':id' => (int)$id]);
    }
    $pdo->commit();
    // SECURITY: Audit only the count, never the personal values removed.
    logAuditEvent($pdo, 'parcel.retention_anonymised', null, null,
        'Anonymised recipient details for ' . count($ids) . ' expired parcel(s)');
    echo 'Anonymised ' . count($ids) . " parcel(s).\n";
} catch (Throwable $e) {
    if ($pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('[ParcelTrack Retention Error] ' . $e->getMessage());
    fwrite(STDERR, "Retention cleanup failed. Check the private server log.\n");
    exit(1);
}
