<?php
// module1_user/logout.php
session_start();
session_unset();
session_destroy();

header("Location: login.php");
exit;
?>
