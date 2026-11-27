<?php
require_once __DIR__ . "/../db.php";
$conn = $GLOBALS['conn'];

// Server-side check: must be admin
if (!isset($_SESSION['role']) || $_SESSION['role'] !== 'admin') {
    header("Location: ../module1_user/login.php?error=admin_required");
    exit;
}

$error = "";
$success = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $parcel_id = $_POST['parcel_id'];
    $rider_id = $_POST['rider_id'];
    $admin_id = $_SESSION['user_id'];

    // Baseline direct update
    $update_sql = "UPDATE parcels SET assigned_rider_id = '$rider_id', current_status = 'Assigned' WHERE id = '$parcel_id'";
    
    if (mysqli_query($conn, $update_sql)) {
        // Fetch rider name
        $rider_query = mysqli_query($conn, "SELECT full_name FROM users WHERE id = '$rider_id'");
        $rider_data = mysqli_fetch_assoc($rider_query);
        $rider_name = $rider_data ? $rider_data['full_name'] : "Rider #$rider_id";

        // Log to history
        $hist_sql = "INSERT INTO parcel_status_history (parcel_id, status, changed_by_user_id, notes) 
                     VALUES ('$parcel_id', 'Assigned', '$admin_id', 'Assigned to $rider_name')";
        mysqli_query($conn, $hist_sql);

        $success = "Parcel successfully assigned to $rider_name!";
    } else {
        $error = "Failed to assign parcel: " . mysqli_error($conn);
    }
}

// Fetch all riders
$riders_res = mysqli_query($conn, "SELECT id, full_name, phone FROM users WHERE role = 'rider' AND status = 'active'");

// Fetch parcels needing assignment or currently assigned
$parcels_res = mysqli_query($conn, "
    SELECT p.*, s.full_name AS seller_name, r.full_name AS rider_name 
    FROM parcels p
    LEFT JOIN users s ON p.seller_id = s.id
    LEFT JOIN users r ON p.assigned_rider_id = r.id
    ORDER BY p.id DESC
");

include __DIR__ . "/../header.php";
?>

<div class="card">
    <h2 class="card-title">Assign Parcels to Delivery Riders</h2>

    <?php if (!empty($error)): ?>
        <div class="alert alert-danger"><?php echo $error; ?></div>
    <?php endif; ?>

    <?php if (!empty($success)): ?>
        <div class="alert alert-success"><?php echo $success; ?></div>
    <?php endif; ?>

    <!-- Assignment Form -->
    <form action="admin_assign.php" method="POST" style="max-width: 600px; margin-bottom: 2rem; background: #f8fafc; padding: 1.2rem; border-radius: 8px; border: 1px solid var(--border);">
        <h4 style="margin-bottom: 1rem; color: var(--dark);">Dispatch / Assign Parcel</h4>

        <div class="form-group">
            <label>Select Parcel</label>
            <select name="parcel_id" class="form-control" required>
                <option value="">-- Choose Parcel to Assign --</option>
                <?php
                $unassigned_parcels = mysqli_query($conn, "SELECT id, tracking_number, recipient_name, recipient_address FROM parcels WHERE current_status = 'Registered' OR assigned_rider_id IS NULL");
                while ($p = mysqli_fetch_assoc($unassigned_parcels)):
                ?>
                    <option value="<?php echo $p['id']; ?>">
                        <?php echo $p['tracking_number']; ?> - <?php echo $p['recipient_name']; ?> (<?php echo substr($p['recipient_address'], 0, 30); ?>...)
                    </option>
                <?php endwhile; ?>
            </select>
        </div>

        <div class="form-group">
            <label>Assign to Rider</label>
            <select name="rider_id" class="form-control" required>
                <option value="">-- Choose Rider --</option>
                <?php while ($r = mysqli_fetch_assoc($riders_res)): ?>
                    <option value="<?php echo $r['id']; ?>">
                        <?php echo $r['full_name']; ?> (<?php echo $r['phone']; ?>)
                    </option>
                <?php endwhile; ?>
            </select>
        </div>

        <button type="submit" class="btn btn-primary">Assign Parcel</button>
    </form>

    <!-- Master List of Parcels & Current Riders -->
    <h3 class="card-title">Current Dispatch Status</h3>
    <div class="table-responsive">
        <table class="table">
            <thead>
                <tr>
                    <th>Tracking #</th>
                    <th>Seller</th>
                    <th>Recipient</th>
                    <th>Address</th>
                    <th>Assigned Rider</th>
                    <th>Status</th>
                </tr>
            </thead>
            <tbody>
                <?php if ($parcels_res && mysqli_num_rows($parcels_res) > 0): ?>
                    <?php while ($row = mysqli_fetch_assoc($parcels_res)): ?>
                        <tr>
                            <td><strong><?php echo $row['tracking_number']; ?></strong></td>
                            <td><?php echo $row['seller_name']; ?></td>
                            <td><?php echo $row['recipient_name']; ?></td>
                            <td><?php echo $row['recipient_address']; ?></td>
                            <td>
                                <?php if (!empty($row['rider_name'])): ?>
                                    <span style="color: var(--primary); font-weight: 500;"><?php echo $row['rider_name']; ?></span>
                                <?php else: ?>
                                    <span style="color: var(--text-muted); font-style: italic;">Unassigned</span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <span class="badge badge-assigned"><?php echo $row['current_status']; ?></span>
                            </td>
                        </tr>
                    <?php endwhile; ?>
                <?php else: ?>
                    <tr><td colspan="6">No parcels registered yet.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include __DIR__ . "/../footer.php"; ?>
