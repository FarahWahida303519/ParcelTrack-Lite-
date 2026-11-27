<?php
// db.php - Database Connection Configuration

// Turn off mysqli default exceptions to provide friendly setup diagnostics
mysqli_report(MYSQLI_REPORT_OFF);

$db_host = "localhost";
$db_user = "root";
$db_pass = "";
$db_name = "parceltrack_db";

// Connect to MySQL server (without specifying DB first to allow auto-creation)
$conn = @mysqli_connect($db_host, $db_user, $db_pass);

if (!$conn) {
    die("<div style='font-family:Segoe UI, sans-serif; padding:2rem; background:#fee2e2; color:#991b1b; border:1px solid #fecaca; border-radius:8px; max-width:650px; margin:3rem auto;'>
        <h2 style='margin-bottom:0.8rem;'>⚠️ Database Connection Error</h2>
        <p>Could not connect to MySQL at <strong>$db_host</strong>.</p>
        <p><strong>How to fix:</strong></p>
        <ol style='margin-left:1.5rem; line-height:1.6;'>
            <li>Open your <strong>XAMPP Control Panel</strong>.</li>
            <li>Click <strong>Start</strong> next to <strong>MySQL</strong>.</li>
            <li>Refresh this browser page.</li>
        </ol>
        <p style='margin-top:1rem; font-size:0.85rem; color:#7f1d1d;'>Technical detail: " . mysqli_connect_error() . "</p>
    </div>");
}

// Auto-create database if it doesn't exist yet
if (!@mysqli_select_db($conn, $db_name)) {
    mysqli_query($conn, "CREATE DATABASE IF NOT EXISTS `$db_name`");
    mysqli_select_db($conn, $db_name);

    // Auto-initialize tables from database.sql
    $sql_file = __DIR__ . '/database.sql';
    if (file_exists($sql_file)) {
        $sql_content = file_get_contents($sql_file);
        mysqli_multi_query($conn, $sql_content);
        while (mysqli_more_results($conn) && mysqli_next_result($conn));
    }
} else {
    // Select the database
    mysqli_select_db($conn, $db_name);
}

// Make connection explicitly available in global scope for IDEs
$GLOBALS['conn'] = $conn;

// Start session if not started already
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}
?>
