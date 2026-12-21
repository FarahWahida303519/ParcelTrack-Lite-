<?php
require_once __DIR__ . '/security_helpers.php';
sendSecurityHeaders();

$base_path = (strpos($_SERVER['PHP_SELF'], 'module') !== false) ? '../' : './';
$user_role = $_SESSION['role'] ?? null;
$username = $_SESSION['username'] ?? null;
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ParcelTrack Lite - KirimCepat</title>
    <link rel="stylesheet" href="<?php echo e($base_path); ?>css/style.css">
</head>
<body>

<nav class="navbar">
    <a href="<?php echo e($base_path); ?>index.php" class="brand">
        ParcelTrack <span>Lite (KirimCepat)</span>
    </a>

    <ul class="nav-links">
        <!-- [MODULE 2] Public Tracking Link -->
        <li><a href="<?php echo e($base_path); ?>module2_parcel/public_track.php">Track Parcel</a></li>

        <?php if (!$user_role): ?>
            <!-- [MODULE 1] Guest Auth Links -->
            <li><a href="<?php echo e($base_path); ?>module1_user/login.php">Login</a></li>
            <li><a href="<?php echo e($base_path); ?>module1_user/register.php">Seller Register</a></li>
        <?php else: ?>
            <!-- Role-Specific Links (UI convenience only; server enforces all permissions) -->
            <?php if ($user_role === 'seller'): ?>
                <!-- [MODULE 2] Seller Parcel Links -->
                <li><a href="<?php echo e($base_path); ?>module2_parcel/my_parcels.php">My Parcels</a></li>
                <li><a href="<?php echo e($base_path); ?>module2_parcel/register_parcel.php">+ Register Parcel</a></li>
            <?php elseif ($user_role === 'rider'): ?>
                <!-- [MODULE 3] Rider Delivery Link -->
                <li><a href="<?php echo e($base_path); ?>module3_delivery/rider_parcels.php">Assigned Deliveries</a></li>
            <?php elseif ($user_role === 'admin'): ?>
                <!-- [MODULE 3] Admin Dashboard & Assign Links -->
                <li><a href="<?php echo e($base_path); ?>module3_delivery/admin_dashboard.php">Dashboard</a></li>
                <li><a href="<?php echo e($base_path); ?>module3_delivery/admin_assign.php">Assign Parcels</a></li>
                <!-- [MODULE 1] Admin User Management & Audit Log Links -->
                <li><a href="<?php echo e($base_path); ?>module1_user/admin_create_rider.php">Manage Riders</a></li>
                <li><a href="<?php echo e($base_path); ?>module1_user/audit_logs.php">Security Logs</a></li>
            <?php endif; ?>

            <!-- [MODULE 1] Authenticated User Account Links -->
            <li><a href="<?php echo e($base_path); ?>module1_user/change_password.php">Change Password</a></li>
            <li><span class="user-badge"><?php echo e($username); ?> (<?php echo e(ucfirst($user_role)); ?>)</span></li>
            <li>
                <!-- [MODULE 1] CSRF-protected POST logout (prevents Logout CSRF attacks) -->
                <form action="<?php echo e($base_path); ?>module1_user/logout.php" method="POST" style="display:inline;">
                    <input type="hidden" name="csrf_token" value="<?php echo e(csrf_token()); ?>">
                    <button type="submit" style="background:none;border:none;color:#fca5a5;cursor:pointer;font-size:0.95rem;padding:0.4rem 0.6rem;">Logout</button>
                </form>
            </li>
        <?php endif; ?>
    </ul>
</nav>

<div class="container">
