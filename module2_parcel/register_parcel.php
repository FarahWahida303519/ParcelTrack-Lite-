<?php
require_once __DIR__ . "/../db.php";
$conn = $GLOBALS['conn'];

// Server-side check: must be logged in as seller
if (!isset($_SESSION['user_id']) || $_SESSION['role'] !== 'seller') {
    header("Location: ../module1_user/login.php?error=seller_required");
    exit;
}

$error = "";
$success = "";
$generated_tracking = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $seller_id = $_SESSION['user_id'];
    $recipient_name = $_POST['recipient_name'];
    $recipient_phone = $_POST['recipient_phone'];
    $recipient_address = $_POST['recipient_address'];
    $parcel_weight = $_POST['parcel_weight'];

    // Generate tracking number (e.g., TRK + random 6 digits)
    $generated_tracking = "TRK" . rand(100000, 999999);

    // Baseline direct insert without input sanitation (for initial functional baseline)
    $sql = "INSERT INTO parcels (tracking_number, seller_id, recipient_name, recipient_phone, recipient_address, parcel_weight, current_status)
            VALUES ('$generated_tracking', '$seller_id', '$recipient_name', '$recipient_phone', '$recipient_address', '$parcel_weight', 'Registered')";

    if (mysqli_query($conn, $sql)) {
        $parcel_id = mysqli_insert_id($conn);

        // Record initial status history
        $history_sql = "INSERT INTO parcel_status_history (parcel_id, status, changed_by_user_id, notes)
                        VALUES ('$parcel_id', 'Registered', '$seller_id', 'Parcel registered by seller')";
        mysqli_query($conn, $history_sql);

        $success = "Parcel registered successfully! Tracking Number: <strong>$generated_tracking</strong>";
    } else {
        $error = "Failed to register parcel: " . mysqli_error($conn);
    }
}

include __DIR__ . "/../header.php";
?>

<div class="card" style="max-width: 650px; margin: 1rem auto;">
    <h2 class="card-title">Register New Parcel</h2>

    <?php if (!empty($error)): ?>
        <div class="alert alert-danger"><?php echo $error; ?></div>
    <?php endif; ?>

    <?php if (!empty($success)): ?>
        <div class="alert alert-success"><?php echo $success; ?></div>
    <?php endif; ?>

    <form action="register_parcel.php" method="POST">
        <div class="form-group">
            <label>Recipient Name</label>
            <input type="text" name="recipient_name" class="form-control" placeholder="e.g. Siti Nurhaliza" required>
        </div>

        <div class="form-group">
            <label>Recipient Phone Number</label>
            <input type="text" name="recipient_phone" class="form-control" placeholder="e.g. 017-8899001" required>
        </div>

        <div class="form-group">
            <label>Delivery Address</label>
            <textarea name="recipient_address" class="form-control" placeholder="Full street address, postcode, city, and state" required></textarea>
        </div>

        <div class="form-group">
            <label>Parcel Weight (kg)</label>
            <input type="number" step="0.01" name="parcel_weight" class="form-control" placeholder="e.g. 1.25" required>
        </div>

        <button type="submit" class="btn btn-primary" style="width: 100%;">Register Parcel & Generate Tracking</button>
    </form>
</div>

<?php include __DIR__ . "/../footer.php"; ?>
