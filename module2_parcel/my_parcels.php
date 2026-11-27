<?php
require_once __DIR__ . "/../db.php";
$conn = $GLOBALS['conn'];

// Server-side check: must be seller
if (!isset($_SESSION['user_id']) || $_SESSION['role'] !== 'seller') {
    header("Location: ../module1_user/login.php?error=seller_required");
    exit;
}

$seller_id = $_SESSION['user_id'];
$search = isset($_GET['search']) ? $_GET['search'] : '';

// Baseline query with direct concatenation (for baseline study of SQLi search)
if (!empty($search)) {
    $sql = "SELECT * FROM parcels WHERE seller_id = '$seller_id' AND (tracking_number LIKE '%$search%' OR recipient_name LIKE '%$search%') ORDER BY id DESC";
} else {
    $sql = "SELECT * FROM parcels WHERE seller_id = '$seller_id' ORDER BY id DESC";
}

$result = mysqli_query($conn, $sql);

include __DIR__ . "/../header.php";
?>

<div class="card">
    <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem; margin-bottom: 1rem;">
        <h2 class="card-title" style="margin-bottom: 0; border: none;">My Registered Parcels</h2>
        <a href="register_parcel.php" class="btn btn-primary btn-sm">+ Register New Parcel</a>
    </div>

    <!-- Search Form -->
    <form action="my_parcels.php" method="GET" style="margin-bottom: 1.5rem;">
        <div style="display: flex; gap: 0.5rem; max-width: 450px;">
            <input type="text" name="search" class="form-control" placeholder="Search by tracking # or recipient name" value="<?php echo $search; ?>">
            <button type="submit" class="btn btn-secondary">Search</button>
            <?php if (!empty($search)): ?>
                <a href="my_parcels.php" class="btn btn-secondary btn-sm" style="display: flex; align-items: center;">Clear</a>
            <?php endif; ?>
        </div>
    </form>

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
                </tr>
            </thead>
            <tbody>
                <?php if ($result && mysqli_num_rows($result) > 0): ?>
                    <?php while ($p = mysqli_fetch_assoc($result)): ?>
                        <?php
                            $status_class = "badge-registered";
                            if ($p['current_status'] === 'Assigned') $status_class = "badge-assigned";
                            elseif ($p['current_status'] === 'Out for Delivery') $status_class = "badge-out-for-delivery";
                            elseif ($p['current_status'] === 'Delivered') $status_class = "badge-delivered";
                            elseif ($p['current_status'] === 'Failed') $status_class = "badge-failed";
                        ?>
                        <tr>
                            <td><strong><?php echo $p['tracking_number']; ?></strong></td>
                            <td><?php echo $p['recipient_name']; ?></td>
                            <td><?php echo $p['recipient_phone']; ?></td>
                            <td><?php echo $p['recipient_address']; ?></td>
                            <td><?php echo $p['parcel_weight']; ?> kg</td>
                            <td><span class="badge <?php echo $status_class; ?>"><?php echo $p['current_status']; ?></span></td>
                            <td><?php echo date("d M Y, h:i A", strtotime($p['created_at'])); ?></td>
                        </tr>
                    <?php endwhile; ?>
                <?php else: ?>
                    <tr>
                        <td colspan="7" style="text-align: center; color: var(--text-muted); padding: 2rem;">
                            No parcels found. <a href="register_parcel.php">Register your first parcel here</a>.
                        </td>
                    </tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include __DIR__ . "/../footer.php"; ?>
