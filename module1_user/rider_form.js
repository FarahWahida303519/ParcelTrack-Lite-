document.addEventListener('DOMContentLoaded', function () {
    var toggle = document.getElementById('toggle_rider_pw');
    if (!toggle) {
        return;
    }
    toggle.addEventListener('change', function () {
        var p1 = document.getElementById('rider_password');
        var p2 = document.getElementById('confirm_password');
        if (!p1 || !p2) {
            return;
        }
        var type = toggle.checked ? 'text' : 'password';
        p1.type = type;
        p2.type = type;
    });
});
