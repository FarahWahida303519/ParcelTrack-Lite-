<?php
require_once __DIR__ . "/../db.php";
$conn = $GLOBALS['conn'];

if (!isset($_SESSION['user_id'])) {
    header("Location: login.php");
    exit;
}

$user_id = $_SESSION['user_id'];
$error = "";
$success = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $current_password = $_POST['current_password'];
    $new_password = $_POST['new_password'];
    $confirm_password = $_POST['confirm_password'];

    // Verify current password (baseline direct check)
    $sql = "SELECT password FROM users WHERE id = '$user_id'";
    $res = mysqli_query($conn, $sql);
    $user = mysqli_fetch_assoc($res);

    if ($user && $user['password'] === $current_password) {
        if ($new_password === $confirm_password) {
            $update_sql = "UPDATE users SET password = '$new_password' WHERE id = '$user_id'";
            if (mysqli_query($conn, $update_sql)) {
                $success = "Password updated successfully!";
            } else {
                $error = "Failed to update password: " . mysqli_error($conn);
            }
        } else {
            $error = "New passwords do not match!";
        }
    } else {
        $error = "Incorrect current password!";
    }
}

include __DIR__ . "/../header.php";
?>

<div style="max-width: 500px; margin: 2rem auto;">
    <div class="card">
        <h2 class="card-title" style="text-align: center;">Change Password</h2>

        <?php if (!empty($error)): ?>
            <div class="alert alert-danger"><?php echo $error; ?></div>
        <?php endif; ?>

        <?php if (!empty($success)): ?>
            <div class="alert alert-success"><?php echo $success; ?></div>
        <?php endif; ?>

        <form action="change_password.php" method="POST">
            <div class="form-group">
                <label>Current Password</label>
                <input type="password" name="current_password" class="form-control" required>
            </div>

            <div class="form-group">
                <label>New Password</label>
                <input type="password" name="new_password" class="form-control" required>
            </div>

            <div class="form-group">
                <label>Confirm New Password</label>
                <input type="password" name="confirm_password" class="form-control" required>
            </div>

            <button type="submit" class="btn btn-primary" style="width: 100%;">Update Password</button>
        </form>
    </div>
</div>

<?php include __DIR__ . "/../footer.php"; ?>
