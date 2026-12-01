<?php
/**
 * module2_parcel/my_parcels.php
 * Module 2: Seller Parcel Inventory & Search (Owner: Farah Wahida - Member 2)
 *
 * RUBRIC & LECTURE SLIDE ALIGNMENT:
 * - Item 1a & 1b (Functionality & Data Handling):
 *     Logged-in Seller views and searches only their own registered parcels.
 * - Item 2a Control 1 (A05:2025 SQL Injection, Slides 30-33 & 77):
 *     Parameterised PDO prepared statement in search + strict allow-list for ORDER BY sorting.
 * - Item 2a Control 2 (A05:2025 Stored & Reflected XSS, Slides 34-37 & 77):
 *     All output (recipient_name, recipient_address, recipient_phone, search term) encoded with e().
 * - Item 2a Control 3 (A01:2025 Broken Access Control / Ownership, Slides 6-13):
 *     requireRole(..., 'seller') + SQL query strictly filters by session seller_id.
 *     Links each row to view_parcel.php?id=... which enforces per-ID ownership (no IDOR).
 * - Item 2a Control 6 & Policy P3 (PDPA 2010):
 *     Personal data is visible only to the owning Seller; no export/download feature exists.
 * - Item 2c & A10:2025 (Exception Handling, Slides 55-58):
 *     Overlong/invalid search inputs and DB errors handled safely without raw SQL errors.
 */

require_once __DIR__ . '/../db.php';
$pdo = $GLOBALS['pdo'];

// ============================================================================
// CONTROL 3 (A01:2025 & Policy P1): Server-Side Role Enforcement
// ============================================================================
requireRole($pdo, '../module1_user/login.php', 'seller');

$sellerId = (int)$_SESSION['user_id'];
$search   = trim((string)($_GET['search'] ?? ''));
$sortKey  = (string)($_GET['sort'] ?? 'newest');
$error    = '';
$parcels  = [];

// ============================================================================
// SLIDE 77 PATTERN (A05:2025): Allow-List for ORDER BY
// Prepared statement placeholders (?) cannot bind column names, so we map user
// input against a fixed allow-list of safe SQL ORDER BY expressions.
// ============================================================================
$allowedSorts = [
    'newest'   => 'id DESC',
    'oldest'   => 'id ASC',
    'tracking' => 'tracking_number ASC',
    'status'   => 'current_status ASC, id DESC',
];

try {
    // Exception Handler 1: Bound search input length (blocks overlong search payloads)
    $searchLen = function_exists('mb_strlen') ? mb_strlen($search, 'UTF-8') : strlen($search);
    if ($searchLen > 100) {
        throw new InvalidArgumentException('Search keyword must be 100 characters or fewer.');
    }

    // Exception Handler 2: Reject tampered sort parameter outside allow-list
    if (!array_key_exists($sortKey, $allowedSorts)) {
        $sortKey = 'newest';
    }
    $orderBySql = $allowedSorts[$sortKey];

    // Control 1 & Control 3 (A05 + A01): Parameterised query scoped strictly to seller_id
    if ($search !== '') {
        $likeParam = '%' . $search . '%';
        $stmt = $pdo->prepare(
            "SELECT id, tracking_number, recipient_name, recipient_phone, recipient_address,
                    parcel_weight, current_status, created_at
             FROM parcels
             WHERE seller_id = :seller_id
               AND (tracking_number LIKE :search_trk OR recipient_name LIKE :search_name)
             ORDER BY {$orderBySql}"
        );
        $stmt->execute([
            ':seller_id'   => $sellerId,
            ':search_trk'  => $likeParam,
            ':search_name' => $likeParam,
        ]);
    } else {
        $stmt = $pdo->prepare(
            "SELECT id, tracking_number, recipient_name, recipient_phone, recipient_address,
                    parcel_weight, current_status, created_at
             FROM parcels
             WHERE seller_id = :seller_id
             ORDER BY {$orderBySql}"
        );
        $stmt->execute([':seller_id' => $sellerId]);
    }

    $parcels = $stmt->fetchAll();
} catch (InvalidArgumentException $e) {
    $error = $e->getMessage();
    $search = '';
} catch (PDOException $e) {
    // Exception Handler 3 (A10:2025): Log SQL error privately, show generic message
    error_log('[ParcelTrack My Parcels DB Error] ' . $e->getMessage());
    http_response_code(500);
    $error = 'Unable to load your parcels right now. Please try again later.';
} catch (Throwable $e) {
    // Exception Handler 4 (A10:2025): Catch-all fail closed
    error_log('[ParcelTrack My Parcels Unexpected Error] ' . $e->getMessage());
    http_response_code(500);
    $error = 'An unexpected error occurred while loading parcels.';
}

include __DIR__ . '/../header.php';
?>

<div class="card">
    <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem; margin-bottom: 1rem;">
        <h2 class="card-title" style="margin-bottom: 0; border: none;">My Registered Parcels</h2>
        <a href="register_parcel.php" class="btn btn-primary btn-sm">+ Register New Parcel</a>
    </div>

    <?php if ($error !== ''): ?>
        <div class="alert alert-danger"><?php echo e($error); ?></div>
    <?php endif; ?>

    <!-- Search & Safe Sort Form -->
    <form action="my_parcels.php" method="GET" style="margin-bottom: 1.5rem;">
        <div style="display: flex; gap: 0.5rem; max-width: 680px; flex-wrap: wrap;">
            <!-- Value escaped with e() to prevent Reflected XSS (Slide 77) -->
            <input type="text" name="search" class="form-control" style="flex: 2; min-width: 220px;"
                   placeholder="Search by tracking # or recipient name"
                   value="<?php echo e($search); ?>">

            <select name="sort" class="form-control" style="flex: 1; min-width: 150px;">
                <option value="newest" <?php echo $sortKey === 'newest' ? 'selected' : ''; ?>>Newest First</option>
                <option value="oldest" <?php echo $sortKey === 'oldest' ? 'selected' : ''; ?>>Oldest First</option>
                <option value="tracking" <?php echo $sortKey === 'tracking' ? 'selected' : ''; ?>>Tracking # (A–Z)</option>
                <option value="status" <?php echo $sortKey === 'status' ? 'selected' : ''; ?>>Status</option>
            </select>

            <button type="submit" class="btn btn-secondary">Search</button>
            <?php if ($search !== '' || $sortKey !== 'newest'): ?>
                <a href="my_parcels.php" class="btn btn-secondary btn-sm" style="display: flex; align-items: center;">Clear</a>
            <?php endif; ?>
        </div>
    </form>

    <?php if ($search !== '' && $error === ''): ?>
        <!-- Reflected search term safely escaped with e() (Slide 77 Line 10 fix) -->
        <p style="font-size: 0.9rem; color: var(--text-muted); margin-bottom: 0.8rem;">
            Showing results for: <strong><?php echo e($search); ?></strong> (<?php echo count($parcels); ?> found)
        </p>
    <?php endif; ?>

    <div class="table-responsive">
        <table class="table">
            <thead>
                <tr>
                    <th>Tracking #</th>
                    <th>Recipient</th>
                    <th>Phone</th>
                    <th>Address</th>
                    <th>Weight</th>
                    <th>Status</th>
                    <th>Created</th>
                    <th>Details</th>
                </tr>
            </thead>
            <tbody>
                <?php if (count($parcels) > 0): ?>
                    <?php foreach ($parcels as $p): ?>
                        <?php
                            $status = (string)$p['current_status'];
                            $statusClass = 'badge-registered';
                            if ($status === 'Assigned') $statusClass = 'badge-assigned';
                            elseif ($status === 'Out for Delivery') $statusClass = 'badge-out-for-delivery';
                            elseif ($status === 'Delivered') $statusClass = 'badge-delivered';
                            elseif ($status === 'Failed') $statusClass = 'badge-failed';
                        ?>
                        <tr>
                            <!-- Control 2 (A05:2025, Slide 34 & 77): Every DB field encoded with e() to block Stored XSS -->
                            <td><strong><?php echo e($p['tracking_number']); ?></strong></td>
                            <td><?php echo e($p['recipient_name']); ?></td>
                            <td><?php echo e($p['recipient_phone']); ?></td>
                            <td><?php echo e($p['recipient_address']); ?></td>
                            <td><?php echo e((string)$p['parcel_weight']); ?> kg</td>
                            <td><span class="badge <?php echo e($statusClass); ?>"><?php echo e($status); ?></span></td>
                            <td><?php echo e(date('d M Y, h:i A', strtotime((string)$p['created_at']))); ?></td>
                            <td>
                                <a href="view_parcel.php?id=<?php echo (int)$p['id']; ?>" class="btn btn-secondary btn-sm">View</a>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php else: ?>
                    <tr>
                        <td colspan="8" style="text-align: center; color: var(--text-muted); padding: 2rem;">
                            No parcels found. <a href="register_parcel.php">Register your first parcel here</a>.
                        </td>
                    </tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include __DIR__ . '/../footer.php'; ?>
