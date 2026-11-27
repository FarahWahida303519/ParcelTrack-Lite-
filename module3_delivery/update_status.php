<?php
require_once __DIR__ . "/../db.php";
$conn = $GLOBALS['conn'];

// Simple check: must be logged in as rider
if (!isset($_SESSION['user_id']) || $_SESSION['role'] !== 'rider') {
    die("Access Denied: Only Riders can access this page.");
}

$rider_id = $_SESSION['user_id'];
$parcel_id = isset($_GET['parcel_id']) ? $_GET['parcel_id'] : '';
$error = "";
$success = "";

// Fetch parcel details
$parcel_sql = "SELECT * FROM parcels WHERE id = '$parcel_id'";
$parcel_res = mysqli_query($conn, $parcel_sql);
$parcel = mysqli_fetch_assoc($parcel_res);

if (!$parcel) {
    die("Parcel record not found.");
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $new_status = $_POST['status'];
    $notes = $_POST['notes'];
    $photo_filename = $parcel['proof_photo']; // keep existing if not uploaded

    // Baseline file upload handling (stores directly in uploads directory)
    if (isset($_FILES['proof_photo']) && $_FILES['proof_photo']['error'] === UPLOAD_ERR_OK) {
        $upload_dir = __DIR__ . "/../uploads/";
        $target_file = $upload_dir . basename($_FILES["proof_photo"]["name"]);
        
        if (move_uploaded_file($_FILES["proof_photo"]["tmp_name"], $target_file)) {
            $photo_filename = basename($_FILES["proof_photo"]["name"]);
        } else {
            $error = "Error uploading proof of delivery photo.";
        }
    }

    if (empty($error)) {
        // Update parcel current status & proof photo
        $update_sql = "UPDATE parcels SET current_status = '$new_status', proof_photo = '$photo_filename' WHERE id = '$parcel_id'";
        
        if (mysqli_query($conn, $update_sql)) {
            // Insert status history record
            $hist_sql = "INSERT INTO parcel_status_history (parcel_id, status, changed_by_user_id, notes) 
                         VALUES ('$parcel_id', '$new_status', '$rider_id', '$notes')";
            mysqli_query($conn, $hist_sql);

            $success = "Delivery status successfully updated to <strong>$new_status</strong>!";
            
            // Refresh parcel info
            $parcel_res = mysqli_query($conn, $parcel_sql);
            $parcel = mysqli_fetch_assoc($parcel_res);
        } else {
            $error = "Database Error: " . mysqli_error($conn);
        }
    }
}

// Fetch status history
$history_res = mysqli_query($conn, "SELECT * FROM parcel_status_history WHERE parcel_id = '$parcel_id' ORDER BY created_at DESC");

include __DIR__ . "/../header.php";
?>

<div style="max-width: 700px; margin: 1rem auto;">
    <div class="card">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem;">
            <h2 class="card-title" style="margin-bottom: 0; border: none;">Update Delivery Status</h2>
            <a href="rider_parcels.php" class="btn btn-secondary btn-sm">&larr; Back to List</a>
        </div>

        <?php if (!empty($error)): ?>
            <div class="alert alert-danger"><?php echo $error; ?></div>
        <?php endif; ?>

        <?php if (!empty($success)): ?>
            <div class="alert alert-success"><?php echo $success; ?></div>
        <?php endif; ?>

        <!-- Parcel Info Summary -->
        <div style="background: #f8fafc; border: 1px solid var(--border); border-radius: 8px; padding: 1rem; margin-bottom: 1.5rem;">
            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 0.5rem; font-size: 0.9rem;">
                <p><strong>Tracking #:</strong> <?php echo $parcel['tracking_number']; ?></p>
                <p><strong>Current Status:</strong> <span class="badge badge-assigned"><?php echo $parcel['current_status']; ?></span></p>
                <p><strong>Recipient:</strong> <?php echo $parcel['recipient_name']; ?></p>
                <p><strong>Phone:</strong> <?php echo $parcel['recipient_phone']; ?></p>
                <p style="grid-column: span 2;"><strong>Address:</strong> <?php echo $parcel['recipient_address']; ?></p>
            </div>
            
            <?php if (!empty($parcel['proof_photo'])): ?>
                <div style="margin-top: 1rem; border-top: 1px solid var(--border); padding-top: 0.8rem;">
                    <strong>Current Proof Photo:</strong><br>
                    <img src="../uploads/<?php echo $parcel['proof_photo']; ?>" alt="Proof of delivery" style="max-width: 200px; border-radius: 4px; margin-top: 0.5rem; border: 1px solid var(--border);">
                </div>
            <?php endif; ?>
        </div>

        <!-- Update Form -->
        <form action="update_status.php?parcel_id=<?php echo $parcel_id; ?>" method="POST" enctype="multipart/form-data">
            <div class="form-group">
                <label>Select New Status</label>
                <select name="status" class="form-control" required>
                    <option value="Out for Delivery" <?php if($parcel['current_status'] === 'Out for Delivery') echo 'selected'; ?>>Out for Delivery</option>
                    <option value="Delivered" <?php if($parcel['current_status'] === 'Delivered') echo 'selected'; ?>>Delivered</option>
                    <option value="Failed" <?php if($parcel['current_status'] === 'Failed') echo 'selected'; ?>>Failed (Delivery Unsuccessful)</option>
                </select>
            </div>

            <div class="form-group">
                <label>Proof-of-Delivery Photo (JPG or PNG)</label>
                <input type="file" name="proof_photo" class="form-control" accept="image/*">
                <small style="color: var(--text-muted); font-size: 0.8rem;">Upload photo of parcel at recipient address or gate.</small>
            </div>

            <div class="form-group">
                <label>Delivery Remarks / Notes</label>
                <input type="text" name="notes" class="form-control" placeholder="e.g. Handed to recipient / Received by neighbor / Gate locked">
            </div>

            <button type="submit" class="btn btn-primary" style="width: 100%;">Save Status Update</button>
        </form>
    </div>

    <!-- History Timeline -->
    <div class="card">
        <h3 class="card-title">Status Progression History</h3>
        <div class="table-responsive">
            <table class="table">
                <thead>
                    <tr>
                        <th>Status</th>
                        <th>Notes</th>
                        <th>Date & Time</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if ($history_res && mysqli_num_rows($history_res) > 0): ?>
                        <?php while ($h = mysqli_fetch_assoc($history_res)): ?>
                            <tr>
                                <td><strong><?php echo $h['status']; ?></strong></td>
                                <td><?php echo $h['notes'] ? $h['notes'] : '-'; ?></td>
                                <td><?php echo date("d M Y, h:i A", strtotime($h['created_at'])); ?></td>
                            </tr>
                        <?php endwhile; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
</div>

<?php include __DIR__ . "/../footer.php"; ?>
