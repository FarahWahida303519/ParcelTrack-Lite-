<?php
require_once __DIR__ . "/../db.php";
$conn = $GLOBALS['conn'];

// Server-side Admin role check - redirect if not admin
if (!isset($_SESSION['role']) || $_SESSION['role'] !== 'admin') {
    header("Location: login.php?error=admin_required");
    exit;
}

$error = "";
$success = "";
$created_info = null;

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $full_name = trim($_POST['full_name']);
    $username = trim($_POST['username']);
    $phone = trim($_POST['phone']);
    $password = $_POST['password'];
    $confirm_password = $_POST['confirm_password'];

    // Security Policy P2 check: Passwords must be at least 10 characters
    if (strlen($password) < 10) {
        $error = "Security Policy P2 Violation: Password must be at least 10 characters long!";
    } elseif ($password !== $confirm_password) {
        $error = "Passwords do not match! Please re-type carefully.";
    } else {
        // Check if username already exists
        $check_sql = "SELECT id FROM users WHERE username = '$username'";
        $check_res = mysqli_query($conn, $check_sql);

        if ($check_res && mysqli_num_rows($check_res) > 0) {
            $error = "Username '$username' is already in use. Please assign a unique username.";
        } else {
            // Baseline direct insert as requested for current phase
            $sql = "INSERT INTO users (username, password, full_name, role, phone, status) 
                    VALUES ('$username', '$password', '$full_name', 'rider', '$phone', 'active')";
            
            if (mysqli_query($conn, $sql)) {
                $success = "Rider account for <strong>$full_name</strong> created successfully!";
                $created_info = [
                    'username' => $username,
                    'password' => $password
                ];
            } else {
                $error = "Database Error: " . mysqli_error($conn);
            }
        }
    }
}

// Fetch all registered riders
$riders_sql = "SELECT * FROM users WHERE role = 'rider' ORDER BY id DESC";
$riders_res = mysqli_query($conn, $riders_sql);

include __DIR__ . "/../header.php";
?>

<div class="card" style="max-width: 700px; margin: 1rem auto;">
    <h2 class="card-title">Create New Rider Account (Admin Portal)</h2>
    <p style="color: var(--text-muted); font-size: 0.9rem; margin-bottom: 1.5rem;">
        Admins must assign a <strong>custom, unique password</strong> for every new rider (minimum 10 characters).
    </p>

    <?php if (!empty($error)): ?>
        <div class="alert alert-danger"><?php echo $error; ?></div>
    <?php endif; ?>

    <?php if (!empty($success)): ?>
        <div class="alert alert-success">
            <?php echo $success; ?>
            <?php if ($created_info): ?>
                <div style="margin-top: 0.8rem; background: #fff; padding: 0.8rem; border-radius: 6px; border: 1px solid #a7f3d0;">
                    <p><strong>Credentials to give to the rider:</strong></p>
                    <p>Username: <code><?php echo $created_info['username']; ?></code></p>
                    <p>Password: <code><?php echo $created_info['password']; ?></code></p>
                </div>
            <?php endif; ?>
        </div>
    <?php endif; ?>

    <form action="admin_create_rider.php" method="POST">
        <div class="form-group">
            <label>Rider Full Name</label>
            <input type="text" name="full_name" class="form-control" placeholder="e.g. Mohd Daniel bin Razak" required>
        </div>

        <div class="form-group">
            <label>Username (Unique identifier)</label>
            <input type="text" name="username" class="form-control" placeholder="e.g. rider_daniel" required>
        </div>

        <div class="form-group">
            <label>Contact Phone Number</label>
            <input type="text" name="phone" class="form-control" placeholder="e.g. 018-9988776" required>
        </div>

        <div style="background: #f8fafc; padding: 1.2rem; border-radius: 8px; border: 1px solid var(--border); margin-bottom: 1.2rem;">
            <h4 style="margin-bottom: 0.8rem; color: var(--dark); font-size: 0.95rem;">
                Custom Rider Password (Security Policy P2)
            </h4>

            <div class="form-group">
                <label>Input Password (Min. 10 characters)</label>
                <input type="password" id="rider_password" name="password" class="form-control" placeholder="Type custom secure password (e.g. DanielRider@2026)" required minlength="10">
                <small style="color: var(--text-muted); font-size: 0.8rem;">Do not use identical or default passwords. Enter a unique password for each rider.</small>
            </div>

            <div class="form-group">
                <label>Confirm Password</label>
                <input type="password" id="confirm_password" name="confirm_password" class="form-control" placeholder="Re-type password to confirm" required minlength="10">
            </div>

            <div style="margin-top: 0.5rem;">
                <label style="font-size: 0.85rem; font-weight: normal; cursor: pointer;">
                    <input type="checkbox" onclick="togglePasswordVisibility()"> Show Password characters
                </label>
            </div>
        </div>

        <button type="submit" class="btn btn-primary" style="width: 100%;">Create Rider Account</button>
    </form>
</div>

<!-- List of Existing Riders -->
<div class="card">
    <h3 class="card-title">Registered Delivery Riders</h3>
    <div class="table-responsive">
        <table class="table">
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Full Name</th>
                    <th>Username</th>
                    <th>Phone</th>
                    <th>Status</th>
                </tr>
            </thead>
            <tbody>
                <?php if ($riders_res && mysqli_num_rows($riders_res) > 0): ?>
                    <?php while ($r = mysqli_fetch_assoc($riders_res)): ?>
                        <tr>
                            <td><?php echo $r['id']; ?></td>
                            <td><strong><?php echo $r['full_name']; ?></strong></td>
                            <td><code><?php echo $r['username']; ?></code></td>
                            <td><?php echo $r['phone']; ?></td>
                            <td><span class="badge badge-delivered"><?php echo $r['status']; ?></span></td>
                        </tr>
                    <?php endwhile; ?>
                <?php else: ?>
                    <tr><td colspan="5">No riders found.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<script>
function togglePasswordVisibility() {
    var p1 = document.getElementById("rider_password");
    var p2 = document.getElementById("confirm_password");
    var type = p1.type === "password" ? "text" : "password";
    p1.type = type;
    p2.type = type;
}
</script>

<?php include __DIR__ . "/../footer.php"; ?>
