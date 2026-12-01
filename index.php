<?php
require_once __DIR__ . "/db.php";
include __DIR__ . "/header.php";
?>

<div class="card" style="text-align: center; padding: 2.5rem 1.5rem;">
    <h1 style="color: var(--primary); margin-bottom: 0.8rem;">Welcome to ParcelTrack Lite</h1>
    <p style="color: var(--text-muted); max-width: 650px; margin: 0 auto 1.5rem auto;">
        Fast, reliable parcel tracking system for <strong>KirimCepat Sdn. Bhd.</strong>
        Serving e-commerce sellers on Shopee and Lazada across Northern Malaysia.
    </p>

    <!-- Public Tracking Quick Search -->
    <div style="max-width: 500px; margin: 0 auto 2rem auto; background: #f8fafc; padding: 1.5rem; border-radius: 8px; border: 1px solid var(--border);">
        <h3 style="margin-bottom: 0.8rem; color: var(--dark);">Instant Public Tracking</h3>
        <form action="module2_parcel/public_track.php" method="GET">
            <div style="display: flex; gap: 0.5rem;">
                <input type="text" name="tracking_number" class="form-control" placeholder="Enter Tracking Number (e.g. TRK10001)" required>
                <button type="submit" class="btn btn-primary">Track</button>
            </div>
        </form>
    </div>

    <?php if (!isset($_SESSION['user_id'])): ?>
        <div style="display: flex; justify-content: center; gap: 1rem; flex-wrap: wrap;">
            <a href="module1_user/login.php" class="btn btn-primary" style="padding: 0.8rem 1.5rem;">User Login</a>
            <a href="module1_user/register.php" class="btn btn-secondary" style="padding: 0.8rem 1.5rem;">Seller Registration</a>
        </div>
    <?php else: ?>
        <!-- Escaped with e() to prevent XSS (A05:2025) -->
        <p style="font-weight: 500;">Logged in as <strong><?php echo e($_SESSION['username'] ?? ''); ?></strong> (<?php echo e(ucfirst($_SESSION['role'] ?? '')); ?>)</p>
        <div style="margin-top: 1rem;">
            <?php if ($_SESSION['role'] === 'seller'): ?>
                <a href="module2_parcel/my_parcels.php" class="btn btn-primary">Go to My Parcels</a>
            <?php elseif ($_SESSION['role'] === 'rider'): ?>
                <a href="module3_delivery/rider_parcels.php" class="btn btn-primary">View Assigned Deliveries</a>
            <?php elseif ($_SESSION['role'] === 'admin'): ?>
                <a href="module3_delivery/admin_dashboard.php" class="btn btn-primary">Open Admin Dashboard</a>
            <?php endif; ?>
        </div>
    <?php endif; ?>
</div>

<!-- Overview Cards for the 3 Modules -->
<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 1.5rem;">
    <div class="card">
        <h3 class="card-title">Module 1: User Management</h3>
        <p style="font-size: 0.9rem; color: var(--text-muted); margin-bottom: 1rem;">
            Handles Seller registration, Admin-managed Rider accounts, secure role assignment, and password management.
        </p>
        <a href="module1_user/login.php" class="btn btn-secondary btn-sm">Access Module 1</a>
    </div>

    <div class="card">
        <h3 class="card-title">Module 2: Parcel & Tracking</h3>
        <p style="font-size: 0.9rem; color: var(--text-muted); margin-bottom: 1rem;">
            Enables Sellers to register parcels and view/search own records. Provides public unauthenticated tracking.
        </p>
        <a href="module2_parcel/public_track.php" class="btn btn-secondary btn-sm">Access Module 2</a>
    </div>

    <div class="card">
        <h3 class="card-title">Module 3: Delivery & Dashboard</h3>
        <p style="font-size: 0.9rem; color: var(--text-muted); margin-bottom: 1rem;">
            Admin parcel dispatching, Rider delivery status updates with photo proof of delivery, and management dashboard.
        </p>
        <a href="module3_delivery/admin_dashboard.php" class="btn btn-secondary btn-sm">Access Module 3</a>
    </div>
</div>

<?php include __DIR__ . "/footer.php"; ?>
