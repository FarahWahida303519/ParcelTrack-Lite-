<?php
/**
 * module3_delivery/admin_dashboard.php
 * Module 3: Secure Admin Delivery Dashboard (Owner: Member 3)
 *
 * RUBRIC & LECTURE SLIDE ALIGNMENT:
 * - Item 1a & 1b (Functionality & Data Handling):
 *     Displays accurate real-time summary counts by status (Registered, Assigned,
 *     Out for Delivery, Delivered, Failed) and parcel inventory with optional filter.
 * - Item 2a Control 2 (A01:2025 Broken Access Control, Slides 10-13):
 *     Server-side requireRole($pdo, ..., 'admin') blocks guests (redirect) and Seller/Rider (HTTP 403).
 * - Item 2a Control 3 (A02/A08:2025 Private Storage, Slides 14 & 47):
 *     Proof-of-delivery photos are NOT linked directly to /uploads/; they go through
 *     authorised view_proof.php?parcel_id=... which enforces Admin/Assigned-Rider checks.
 * - Item 2a Control 5 (A05:2025 SQL Injection, Slides 30-33):
 *     Validates ?status= against strict allow-list + uses PDO prepared statements.
 * - Item 2a Control 6 (A05:2025 Stored & Reflected XSS, Slides 34-37):
 *     Every echoed DB field and status filter text is HTML-encoded with e().
 * - Item 2c & A10:2025 (Fail Closed, Slides 55-58):
 *     Invalid filter values and DB query errors handled safely without leaking SQL details.
 */

require_once __DIR__ . '/../db.php';
require_once __DIR__ . '/module3_helpers.php';
$pdo = $GLOBALS['pdo'];

// ============================================================================
// CONTROL 2 (A01:2025 & Policy P1): Server-Side Admin Role Check
// Directly satisfies Item 3a ("opening the dashboard URL without Admin login").
// ============================================================================
requireRole($pdo, '../module1_user/login.php', 'admin');

$counts = [
    'Registered'       => 0,
    'Assigned'         => 0,
    'Out for Delivery' => 0,
    'Delivered'        => 0,
    'Failed'           => 0,
    'Total'            => 0,
];

$rawFilter    = trim((string)($_GET['status'] ?? ''));
$filterStatus = '';
$error        = '';
$parcels      = [];

try {
    // Exception Handler 1 (Control 5 & A05:2025): Validate status filter against strict allow-list
    $filterStatus = validateDashboardStatusFilter($rawFilter);

    // Fetch accurate status counts (Item 1b)
    $countStmt = $pdo->query('SELECT current_status, COUNT(*) AS cnt FROM parcels GROUP BY current_status');
    foreach ($countStmt->fetchAll() as $row) {
        $st = (string)$row['current_status'];
        $cnt = (int)$row['cnt'];
        if (array_key_exists($st, $counts)) {
            $counts[$st] = $cnt;
        }
        $counts['Total'] += $cnt;
    }

    // Control 5 (A05:2025): Parameterised query for filtered parcel inventory
    if ($filterStatus !== '') {
        $parcelsStmt = $pdo->prepare(
            'SELECT p.id, p.tracking_number, p.recipient_name, p.recipient_phone,
                    p.recipient_address, p.parcel_weight, p.current_status, p.proof_photo,
                    s.full_name AS seller_name, r.full_name AS rider_name
             FROM parcels p
             LEFT JOIN users s ON p.seller_id = s.id
             LEFT JOIN users r ON p.assigned_rider_id = r.id
             WHERE p.current_status = :status
             ORDER BY p.id DESC'
        );
        $parcelsStmt->execute([':status' => $filterStatus]);
    } else {
        $parcelsStmt = $pdo->query(
            'SELECT p.id, p.tracking_number, p.recipient_name, p.recipient_phone,
                    p.recipient_address, p.parcel_weight, p.current_status, p.proof_photo,
                    s.full_name AS seller_name, r.full_name AS rider_name
             FROM parcels p
             LEFT JOIN users s ON p.seller_id = s.id
             LEFT JOIN users r ON p.assigned_rider_id = r.id
             ORDER BY p.id DESC'
        );
    }

    $parcels = $parcelsStmt->fetchAll();
} catch (InvalidArgumentException $e) {
    // Exception Handler 2: Invalid/SQLi status filter caught safely
    http_response_code(400);
    $error = $e->getMessage();
} catch (PDOException $e) {
    // Exception Handler 3 (A10:2025): Log SQL errors privately, show generic message
    error_log('[ParcelTrack Admin Dashboard DB Error] ' . $e->getMessage());
    http_response_code(500);
    $error = 'Unable to load dashboard data right now. Please try again later.';
} catch (Throwable $e) {
    // Exception Handler 4 (A10:2025): Catch-all fail closed
    error_log('[ParcelTrack Admin Dashboard Unexpected Error] ' . $e->getMessage());
    http_response_code(500);
    $error = 'An unexpected error occurred while loading the dashboard.';
}

include __DIR__ . '/../header.php';
?>

<div class="card">
    <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem; margin-bottom: 1rem;">
        <div>
            <h2 class="card-title" style="margin-bottom: 0.2rem; border: none;">Admin Delivery Dashboard</h2>
            <p style="color: var(--text-muted); font-size: 0.9rem;">Overview of all parcels across Northern Malaysia</p>
        </div>
        <div style="display: flex; gap: 0.5rem;">
            <a href="admin_assign.php" class="btn btn-primary btn-sm">Dispatch Parcels</a>
            <a href="../module1_user/admin_create_rider.php" class="btn btn-secondary btn-sm">+ Add Rider</a>
        </div>
    </div>

    <?php if ($error !== ''): ?>
        <div class="alert alert-danger"><?php echo e($error); ?></div>
    <?php endif; ?>

    <!-- Summary Stats Grid -->
    <div class="stats-grid">
        <div class="stat-card">
            <div class="stat-label">Total Parcels</div>
            <div class="stat-number"><?php echo (int)$counts['Total']; ?></div>
            <a href="admin_dashboard.php" style="font-size: 0.8rem; color: var(--secondary); text-decoration: none;">View All</a>
        </div>
        <div class="stat-card">
            <div class="stat-label">Registered (Pending)</div>
            <div class="stat-number" style="color: #64748b;"><?php echo (int)$counts['Registered']; ?></div>
            <a href="admin_dashboard.php?status=Registered" style="font-size: 0.8rem; color: var(--secondary); text-decoration: none;">Filter</a>
        </div>
        <div class="stat-card">
            <div class="stat-label">Assigned</div>
            <div class="stat-number" style="color: #0284c7;"><?php echo (int)$counts['Assigned']; ?></div>
            <a href="admin_dashboard.php?status=Assigned" style="font-size: 0.8rem; color: var(--secondary); text-decoration: none;">Filter</a>
        </div>
        <div class="stat-card">
            <div class="stat-label">Out for Delivery</div>
            <div class="stat-number" style="color: #d97706;"><?php echo (int)$counts['Out for Delivery']; ?></div>
            <a href="admin_dashboard.php?status=Out%20for%20Delivery" style="font-size: 0.8rem; color: var(--secondary); text-decoration: none;">Filter</a>
        </div>
        <div class="stat-card">
            <div class="stat-label">Delivered</div>
            <div class="stat-number" style="color: #059669;"><?php echo (int)$counts['Delivered']; ?></div>
            <a href="admin_dashboard.php?status=Delivered" style="font-size: 0.8rem; color: var(--secondary); text-decoration: none;">Filter</a>
        </div>
        <div class="stat-card">
            <div class="stat-label">Failed</div>
            <div class="stat-number" style="color: #dc2626;"><?php echo (int)$counts['Failed']; ?></div>
            <a href="admin_dashboard.php?status=Failed" style="font-size: 0.8rem; color: var(--secondary); text-decoration: none;">Filter</a>
        </div>
    </div>

    <!-- Master Parcels Table -->
    <div style="display: flex; justify-content: space-between; align-items: center; margin-top: 1.5rem; margin-bottom: 0.8rem;">
        <h3 style="font-size: 1.1rem; color: var(--dark);">
            Parcel Inventory
            <?php if ($filterStatus !== ''): ?>
                <!-- Escaped with e() to prevent Reflected XSS (A05:2025) -->
                - Filtered by: <em><?php echo e($filterStatus); ?></em>
            <?php endif; ?>
        </h3>
        <?php if ($filterStatus !== ''): ?>
            <a href="admin_dashboard.php" class="btn btn-secondary btn-sm">Clear Filter</a>
        <?php endif; ?>
    </div>

    <div class="table-responsive">
        <table class="table">
            <thead>
                <tr>
                    <th>Tracking #</th>
                    <th>Seller</th>
                    <th>Recipient</th>
                    <th>Contact</th>
                    <th>Address</th>
                    <th>Weight</th>
                    <th>Assigned Rider</th>
                    <th>Status</th>
                    <th>Proof</th>
                </tr>
            </thead>
            <tbody>
                <?php if (count($parcels) > 0): ?>
                    <?php foreach ($parcels as $p): ?>
                        <?php
                            $st = (string)$p['current_status'];
                            $statusClass = 'badge-registered';
                            if ($st === 'Assigned') $statusClass = 'badge-assigned';
                            elseif ($st === 'Out for Delivery') $statusClass = 'badge-out-for-delivery';
                            elseif ($st === 'Delivered') $statusClass = 'badge-delivered';
                            elseif ($st === 'Failed') $statusClass = 'badge-failed';
                        ?>
                        <tr>
                            <!-- Control 6 (A05:2025, Slide 34): Every output escaped with e() -->
                            <td><strong><?php echo e($p['tracking_number']); ?></strong></td>
                            <td><?php echo e($p['seller_name']); ?></td>
                            <td><?php echo e($p['recipient_name']); ?></td>
                            <td><?php echo e($p['recipient_phone']); ?></td>
                            <td><?php echo e($p['recipient_address']); ?></td>
                            <td><?php echo e((string)$p['parcel_weight']); ?> kg</td>
                            <td>
                                <?php if (!empty($p['rider_name'])): ?>
                                    <?php echo e($p['rider_name']); ?>
                                <?php else: ?>
                                    <span style="color: var(--text-muted); font-style:italic;">None</span>
                                <?php endif; ?>
                            </td>
                            <td><span class="badge <?php echo e($statusClass); ?>"><?php echo e($st); ?></span></td>
                            <td>
                                <?php if (isValidStoredProofFilename($p['proof_photo'])): ?>
                                    <!-- Control 3 (A02/A08:2025, Slide 14): Served via authorised view_proof.php -->
                                    <a href="view_proof.php?parcel_id=<?php echo (int)$p['id']; ?>" target="_blank" style="color: var(--secondary); font-size: 0.85rem; font-weight: 500;">View Photo</a>
                                <?php else: ?>
                                    <span style="color: var(--text-muted); font-size: 0.8rem;">-</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php else: ?>
                    <tr><td colspan="9" style="text-align: center; color: var(--text-muted); padding: 1.5rem;">No parcels recorded.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include __DIR__ . '/../footer.php'; ?>
