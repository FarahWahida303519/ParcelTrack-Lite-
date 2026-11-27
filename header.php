<?php
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}
$base_path = (strpos($_SERVER['PHP_SELF'], 'module') !== false) ? '../' : './';
$user_role = isset($_SESSION['role']) ? $_SESSION['role'] : null;
$username = isset($_SESSION['username']) ? $_SESSION['username'] : null;
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ParcelTrack Lite - KirimCepat</title>
    <link rel="stylesheet" href="<?php echo $base_path; ?>style.css">
</head>
<body>

<nav class="navbar">
    <a href="<?php echo $base_path; ?>index.php" class="brand">
        ParcelTrack <span>Lite (KirimCepat)</span>
    </a>
    
    <ul class="nav-links">
        <li><a href="<?php echo $base_path; ?>module2_parcel/public_track.php">Track Parcel</a></li>
        
        <?php if (!$user_role): ?>
            <!-- Guest Links -->
            <li><a href="<?php echo $base_path; ?>module1_user/login.php">Login</a></li>
            <li><a href="<?php echo $base_path; ?>module1_user/register.php">Seller Register</a></li>
        <?php else: ?>
            <!-- Role-Specific Links -->
            <?php if ($user_role === 'seller'): ?>
                <li><a href="<?php echo $base_path; ?>module2_parcel/my_parcels.php">My Parcels</a></li>
                <li><a href="<?php echo $base_path; ?>module2_parcel/register_parcel.php">+ Register Parcel</a></li>
            <?php elseif ($user_role === 'rider'): ?>
                <li><a href="<?php echo $base_path; ?>module3_delivery/rider_parcels.php">Assigned Deliveries</a></li>
            <?php elseif ($user_role === 'admin'): ?>
                <li><a href="<?php echo $base_path; ?>module3_delivery/admin_dashboard.php">Dashboard</a></li>
                <li><a href="<?php echo $base_path; ?>module3_delivery/admin_assign.php">Assign Parcels</a></li>
                <li><a href="<?php echo $base_path; ?>module1_user/admin_create_rider.php">+ Add Rider</a></li>
            <?php endif; ?>
            
            <li><a href="<?php echo $base_path; ?>module1_user/change_password.php">Change Password</a></li>
            <li><span class="user-badge"><?php echo $username; ?> (<?php echo ucfirst($user_role); ?>)</span></li>
            <li><a href="<?php echo $base_path; ?>module1_user/logout.php" style="color: #fca5a5;">Logout</a></li>
        <?php endif; ?>
    </ul>
</nav>

<div class="container">
