<?php
require_once __DIR__ . "/../db.php";
$conn = $GLOBALS['conn'];

$error = "";
$success = "";

// Check for redirect errors
if (isset($_GET['error'])) {
    if ($_GET['error'] === 'admin_required') {
        $error = "Access Restricted: Please log in with an <strong>Admin</strong> account to access that page.";
    } elseif ($_GET['error'] === 'rider_required') {
        $error = "Access Restricted: Please log in with a <strong>Rider</strong> account to access that page.";
    } elseif ($_GET['error'] === 'seller_required') {
        $error = "Access Restricted: Please log in with a <strong>Seller</strong> account to access that page.";
    }
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $username = $_POST['username'];
    $password = $_POST['password'];

    // Baseline insecure query (without prepared statements as requested for initial phase)
    $sql = "SELECT * FROM users WHERE username = '$username' AND password = '$password'";
    $result = mysqli_query($conn, $sql);

    if ($result && mysqli_num_rows($result) > 0) {
        $user = mysqli_fetch_assoc($result);
        
        // Save user into session
        $_SESSION['user_id'] = $user['id'];
        $_SESSION['username'] = $user['username'];
        $_SESSION['full_name'] = $user['full_name'];
        $_SESSION['role'] = $user['role'];

        // Redirect based on role
        if ($user['role'] === 'seller') {
            header("Location: ../module2_parcel/my_parcels.php");
            exit;
        } elseif ($user['role'] === 'rider') {
            header("Location: ../module3_delivery/rider_parcels.php");
            exit;
        } elseif ($user['role'] === 'admin') {
            header("Location: ../module3_delivery/admin_dashboard.php");
            exit;
        } else {
            header("Location: ../index.php");
            exit;
        }
    } else {
        $error = "Invalid username or password!";
    }
}

include __DIR__ . "/../header.php";
?>

<div style="max-width: 450px; margin: 2rem auto;">
    <div class="card">
        <h2 class="card-title" style="text-align: center;">User Login</h2>

        <?php if (!empty($error)): ?>
            <div class="alert alert-danger"><?php echo $error; ?></div>
        <?php endif; ?>

        <?php if (isset($_GET['registered'])): ?>
            <div class="alert alert-success">Registration successful! You can now log in.</div>
        <?php endif; ?>

        <form action="login.php" method="POST">
            <div class="form-group">
                <label>Username</label>
                <input type="text" name="username" class="form-control" placeholder="Enter username" required>
            </div>

            <div class="form-group">
                <label>Password</label>
                <input type="password" name="password" class="form-control" placeholder="Enter password" required>
            </div>

            <button type="submit" class="btn btn-primary" style="width: 100%;">Login</button>
        </form>

        <div style="text-align: center; margin-top: 1.2rem; font-size: 0.9rem;">
            <p>Are you an online seller? <a href="register.php">Register here</a></p>
            <p style="margin-top: 0.8rem; color: var(--text-muted); font-size: 0.8rem;">
                Default demo accounts: <br>
                Admin: <code>admin</code> / <code>admin123</code><br>
                Seller: <code>seller1</code> / <code>seller123</code><br>
                Rider: <code>rider1</code> / <code>rider123</code>
            </p>
        </div>
    </div>
</div>

<?php include __DIR__ . "/../footer.php"; ?>
