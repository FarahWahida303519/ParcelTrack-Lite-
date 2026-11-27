<?php
require_once __DIR__ . "/../db.php";
$conn = $GLOBALS['conn'];

$tracking_number = isset($_GET['tracking_number']) ? trim($_GET['tracking_number']) : '';
$history_records = [];
$parcel_found = false;
$error = "";

if (!empty($tracking_number)) {
    // Baseline query (unparameterized query for baseline test scenarios)
    $parcel_sql = "SELECT id, tracking_number, current_status FROM parcels WHERE tracking_number = '$tracking_number'";
    $parcel_res = mysqli_query($conn, $parcel_sql);

    if ($parcel_res && mysqli_num_rows($parcel_res) > 0) {
        $parcel = mysqli_fetch_assoc($parcel_res);
        $parcel_found = true;
        $parcel_id = $parcel['id'];

        // Fetch status history (only status and timestamp to protect personal data)
        $history_sql = "SELECT status, created_at, notes FROM parcel_status_history WHERE parcel_id = '$parcel_id' ORDER BY created_at ASC";
        $history_res = mysqli_query($conn, $history_sql);

        while ($row = mysqli_fetch_assoc($history_res)) {
            $history_records[] = $row;
        }
    } else {
        $error = "No parcel found matching tracking number: '$tracking_number'";
    }
}

include __DIR__ . "/../header.php";
?>

<div style="max-width: 650px; margin: 1rem auto;">
    <div class="card">
        <h2 class="card-title" style="text-align: center;">Public Parcel Tracking</h2>
        <p style="text-align: center; color: var(--text-muted); font-size: 0.9rem; margin-bottom: 1.5rem;">
            Check real-time delivery status. (No login required)
        </p>

        <form action="public_track.php" method="GET" style="margin-bottom: 1.5rem;">
            <div style="display: flex; gap: 0.5rem;">
                <input type="text" name="tracking_number" class="form-control" placeholder="Enter tracking number (e.g. TRK10001)" value="<?php echo $tracking_number; ?>" required>
                <button type="submit" class="btn btn-primary">Track</button>
            </div>
        </form>

        <?php if (!empty($error)): ?>
            <div class="alert alert-danger"><?php echo $error; ?></div>
        <?php endif; ?>

        <?php if ($parcel_found): ?>
            <div style="background: #f8fafc; border: 1px solid var(--border); border-radius: 8px; padding: 1.5rem; margin-top: 1rem;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem; border-bottom: 1px solid var(--border); padding-bottom: 0.5rem;">
                    <div>
                        <span style="font-size: 0.85rem; color: var(--text-muted);">Tracking Number:</span>
                        <h3 style="color: var(--primary);"><?php echo $parcel['tracking_number']; ?></h3>
                    </div>
                    <div>
                        <span class="badge badge-assigned" style="font-size: 0.85rem;"><?php echo $parcel['current_status']; ?></span>
                    </div>
                </div>

                <h4 style="margin-bottom: 1rem; color: var(--dark);">Tracking History</h4>

                <div style="border-left: 3px solid var(--secondary); padding-left: 1.2rem; margin-left: 0.5rem;">
                    <?php foreach ($history_records as $hist): ?>
                        <div style="margin-bottom: 1.2rem; position: relative;">
                            <div style="font-weight: 600; color: var(--dark); font-size: 1rem;">
                                <?php echo $hist['status']; ?>
                            </div>
                            <div style="font-size: 0.85rem; color: var(--text-muted);">
                                <?php echo date("d M Y, h:i A", strtotime($hist['created_at'])); ?>
                            </div>
                            <?php if (!empty($hist['notes'])): ?>
                                <div style="font-size: 0.85rem; color: #475569; margin-top: 0.2rem;">
                                    <?php echo $hist['notes']; ?>
                                </div>
                            <?php endif; ?>
                        </div>
                    <?php endforeach; ?>
                </div>

                <div style="margin-top: 1.5rem; padding: 0.8rem; background: #e0f2fe; border-radius: 6px; font-size: 0.8rem; color: #0369a1;">
                    <strong>Privacy Notice:</strong> In compliance with the Personal Data Protection Act (PDPA 2010), recipient names, contact numbers, and delivery addresses are kept strictly confidential and not displayed here.
                </div>
            </div>
        <?php endif; ?>
    </div>
</div>

<?php include __DIR__ . "/../footer.php"; ?>
