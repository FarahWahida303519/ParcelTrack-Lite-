<?php
require_once __DIR__ . "/../db.php";
$conn = $GLOBALS['conn'];

// Server-side check: must be logged in as rider
if (!isset($_SESSION['user_id']) || $_SESSION['role'] !== 'rider') {
    header("Location: ../module1_user/login.php?error=rider_required");
    exit;
}

$rider_id = $_SESSION['user_id'];

// Baseline query for assigned parcels
$sql = "SELECT * FROM parcels WHERE assigned_rider_id = '$rider_id' ORDER BY id DESC";
$result = mysqli_query($conn, $sql);

include __DIR__ . "/../header.php";
?>

<div class="card">
    <h2 class="card-title">My Assigned Deliveries</h2>
    <p style="color: var(--text-muted); font-size: 0.9rem; margin-bottom: 1.5rem;">
        List of parcels currently assigned to you for delivery.
    </p>

    <div class="table-responsive">
        <table class="table">
            <thead>
                <tr>
                    <th>Tracking #</th>
                    <th>Recipient</th>
                    <th>Contact Phone</th>
                    <th>Delivery Address</th>
                    <th>Weight</th>
                    <th>Status</th>
                    <th>Action</th>
                </tr>
            </thead>
            <tbody>
                <?php if ($result && mysqli_num_rows($result) > 0): ?>
                    <?php while ($p = mysqli_fetch_assoc($result)): ?>
                        <?php
                            $status_class = "badge-assigned";
                            if ($p['current_status'] === 'Out for Delivery') $status_class = "badge-out-for-delivery";
                            elseif ($p['current_status'] === 'Delivered') $status_class = "badge-delivered";
                            elseif ($p['current_status'] === 'Failed') $status_class = "badge-failed";
                        ?>
                        <tr>
                            <td><strong><?php echo $p['tracking_number']; ?></strong></td>
                            <td><?php echo $p['recipient_name']; ?></td>
                            <td><a href="tel:<?php echo $p['recipient_phone']; ?>" style="color: var(--secondary); font-weight: 500;"><?php echo $p['recipient_phone']; ?></a></td>
                            <td><?php echo $p['recipient_address']; ?></td>
                            <td><?php echo $p['parcel_weight']; ?> kg</td>
                            <td><span class="badge <?php echo $status_class; ?>"><?php echo $p['current_status']; ?></span></td>
                            <td>
                                <a href="update_status.php?parcel_id=<?php echo $p['id']; ?>" class="btn btn-primary btn-sm">
                                    Update Status
                                </a>
                            </td>
                        </tr>
                    <?php endwhile; ?>
                <?php else: ?>
                    <tr>
                        <td colspan="7" style="text-align: center; color: var(--text-muted); padding: 2rem;">
                            You have no assigned deliveries at this time.
                        </td>
                    </tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include __DIR__ . "/../footer.php"; ?>
