<?php
require_once __DIR__ . "/../db.php";
$conn = $GLOBALS['conn'];

$error = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $username = $_POST['username'];
    $password = $_POST['password'];
    $full_name = $_POST['full_name'];
    $phone = $_POST['phone'];

    // Check if username already exists
    $check_sql = "SELECT id FROM users WHERE username = '$username'";
    $check_res = mysqli_query($conn, $check_sql);

    if ($check_res && mysqli_num_rows($check_res) > 0) {
        $error = "Username already taken! Please choose another.";
    } else {
        // Baseline direct insert without password hashing as requested for baseline
        $sql = "INSERT INTO users (username, password, full_name, role, phone, status) 
                VALUES ('$username', '$password', '$full_name', 'seller', '$phone', 'active')";
        
        if (mysqli_query($conn, $sql)) {
            header("Location: login.php?registered=1");
            exit;
        } else {
            $error = "Database error: " . mysqli_error($conn);
        }
    }
}

include __DIR__ . "/../header.php";
?>

<div style="max-width: 500px; margin: 2rem auto;">
    <div class="card">
        <h2 class="card-title" style="text-align: center;">Seller Self-Registration</h2>

        <?php if (!empty($error)): ?>
            <div class="alert alert-danger"><?php echo $error; ?></div>
        <?php endif; ?>

        <form action="register.php" method="POST">
            <div class="form-group">
                <label>Username</label>
                <input type="text" name="username" class="form-control" placeholder="e.g. shopee_seller01" required>
            </div>

            <div class="form-group">
                <label>Store / Business Name</label>
                <input type="text" name="full_name" class="form-control" placeholder="e.g. Jaya Gadget Store" required>
            </div>

            <div class="form-group">
                <label>Contact Phone</label>
                <input type="text" name="phone" class="form-control" placeholder="e.g. 012-3456789" required>
            </div>

            <div class="form-group">
                <label>Password</label>
                <input type="password" name="password" class="form-control" placeholder="Create a password" required>
            </div>

            <button type="submit" class="btn btn-primary" style="width: 100%;">Create Seller Account</button>
        </form>

        <div style="text-align: center; margin-top: 1.2rem; font-size: 0.9rem;">
            <p>Already have an account? <a href="login.php">Log in</a></p>
        </div>
    </div>
</div>

<?php include __DIR__ . "/../footer.php"; ?>
