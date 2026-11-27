<?php
require_once __DIR__ . "/../db.php";
$conn = $GLOBALS['conn'];

// Server-side check: must be admin
if (!isset($_SESSION['role']) || $_SESSION['role'] !== 'admin') {
    header("Location: ../module1_user/login.php?error=admin_required");
    exit;
}

// Fetch counts for dashboard cards
$counts = [
    'Registered' => 0,
    'Assigned' => 0,
    'Out for Delivery' => 0,
    'Delivered' => 0,
    'Failed' => 0,
    'Total' => 0
];

$count_sql = "SELECT current_status, COUNT(*) as count FROM parcels GROUP BY current_status";
$count_res = mysqli_query($conn, $count_sql);

if ($count_res) {
    while ($row = mysqli_fetch_assoc($count_res)) {
        if (isset($counts[$row['current_status']])) {
            $counts[$row['current_status']] = (int)$row['count'];
        }
        $counts['Total'] += (int)$row['count'];
    }
}

// Filter by status if selected
$filter_status = isset($_GET['status']) ? $_GET['status'] : '';

if (!empty($filter_status)) {
    $parcels_sql = "
        SELECT p.*, s.full_name AS seller_name, r.full_name AS rider_name 
        FROM parcels p
        LEFT JOIN users s ON p.seller_id = s.id
        LEFT JOIN users r ON p.assigned_rider_id = r.id
        WHERE p.current_status = '$filter_status'
        ORDER BY p.id DESC
    ";
} else {
    $parcels_sql = "
        SELECT p.*, s.full_name AS seller_name, r.full_name AS rider_name 
        FROM parcels p
        LEFT JOIN users s ON p.seller_id = s.id
        LEFT JOIN users r ON p.assigned_rider_id = r.id
        ORDER BY p.id DESC
    ";
}

$parcels_res = mysqli_query($conn, $parcels_sql);

include __DIR__ . "/../header.php";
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

    <!-- Summary Stats Grid -->
    <div class="stats-grid">
        <div class="stat-card">
            <div class="stat-label">Total Parcels</div>
            <div class="stat-number"><?php echo $counts['Total']; ?></div>
            <a href="admin_dashboard.php" style="font-size: 0.8rem; color: var(--secondary); text-decoration: none;">View All</a>
        </div>
        <div class="stat-card">
            <div class="stat-label">Registered (Pending)</div>
            <div class="stat-number" style="color: #64748b;"><?php echo $counts['Registered']; ?></div>
            <a href="admin_dashboard.php?status=Registered" style="font-size: 0.8rem; color: var(--secondary); text-decoration: none;">Filter</a>
        </div>
        <div class="stat-card">
            <div class="stat-label">Assigned</div>
            <div class="stat-number" style="color: #0284c7;"><?php echo $counts['Assigned']; ?></div>
            <a href="admin_dashboard.php?status=Assigned" style="font-size: 0.8rem; color: var(--secondary); text-decoration: none;">Filter</a>
        </div>
        <div class="stat-card">
            <div class="stat-label">Out for Delivery</div>
            <div class="stat-number" style="color: #d97706;"><?php echo $counts['Out for Delivery']; ?></div>
            <a href="admin_dashboard.php?status=Out for Delivery" style="font-size: 0.8rem; color: var(--secondary); text-decoration: none;">Filter</a>
        </div>
        <div class="stat-card">
            <div class="stat-label">Delivered</div>
            <div class="stat-number" style="color: #059669;"><?php echo $counts['Delivered']; ?></div>
            <a href="admin_dashboard.php?status=Delivered" style="font-size: 0.8rem; color: var(--secondary); text-decoration: none;">Filter</a>
        </div>
        <div class="stat-card">
            <div class="stat-label">Failed</div>
            <div class="stat-number" style="color: #dc2626;"><?php echo $counts['Failed']; ?></div>
            <a href="admin_dashboard.php?status=Failed" style="font-size: 0.8rem; color: var(--secondary); text-decoration: none;">Filter</a>
        </div>
    </div>

    <!-- Master Parcels Table -->
    <div style="display: flex; justify-content: space-between; align-items: center; margin-top: 1.5rem; margin-bottom: 0.8rem;">
        <h3 style="font-size: 1.1rem; color: var(--dark);">
            Parcel Inventory <?php if (!empty($filter_status)) echo " - Filtered by: <em>$filter_status</em>"; ?>
        </h3>
        <?php if (!empty($filter_status)): ?>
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
                <?php if ($parcels_res && mysqli_num_rows($parcels_res) > 0): ?>
                    <?php while ($p = mysqli_fetch_assoc($parcels_res)): ?>
                        <?php
                            $status_class = "badge-registered";
                            if ($p['current_status'] === 'Assigned') $status_class = "badge-assigned";
                            elseif ($p['current_status'] === 'Out for Delivery') $status_class = "badge-out-for-delivery";
                            elseif ($p['current_status'] === 'Delivered') $status_class = "badge-delivered";
                            elseif ($p['current_status'] === 'Failed') $status_class = "badge-failed";
                        ?>
                        <tr>
                            <td><strong><?php echo $p['tracking_number']; ?></strong></td>
                            <td><?php echo $p['seller_name']; ?></td>
                            <td><?php echo $p['recipient_name']; ?></td>
                            <td><?php echo $p['recipient_phone']; ?></td>
                            <td><?php echo $p['recipient_address']; ?></td>
                            <td><?php echo $p['parcel_weight']; ?> kg</td>
                            <td>
                                <?php echo $p['rider_name'] ? $p['rider_name'] : '<span style="color: var(--text-muted); font-style:italic;">None</span>'; ?>
                            </td>
                            <td><span class="badge <?php echo $status_class; ?>"><?php echo $p['current_status']; ?></span></td>
                            <td>
                                <?php if (!empty($p['proof_photo'])): ?>
                                    <a href="../uploads/<?php echo $p['proof_photo']; ?>" target="_blank" style="color: var(--secondary); font-size: 0.85rem; font-weight: 500;">View Photo</a>
                                <?php else: ?>
                                    <span style="color: var(--text-muted); font-size: 0.8rem;">-</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endwhile; ?>
                <?php else: ?>
                    <tr><td colspan="9" style="text-align: center; color: var(--text-muted); padding: 1.5rem;">No parcels recorded.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include __DIR__ . "/../footer.php"; ?>
