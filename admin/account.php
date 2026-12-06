<?php
/* =========================================================
   Account — change the admin password. Needs the current
   password, so a session left open on a shared computer
   cannot be used to lock the owner out.
   ========================================================= */

declare(strict_types=1);

require_once __DIR__ . '/_auth.php';

require_admin();

$error  = '';
$notice = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {

    $action  = (string) ($_POST['action'] ?? '');
    $current = (string) ($_POST['current'] ?? '');

    if (!csrf_check()) {
        $error = 'Your session expired. Please try again.';
    } elseif (login_is_locked()) {
        $error = 'Too many wrong passwords. Try again in ' . LOGIN_LOCKOUT_MINUTES . ' minutes.';
    } elseif (!admin_password_verify($current)) {
        login_attempt_record();
        $error = 'Your current password is incorrect.';
    } elseif ($action === 'password') {
        $p1 = (string) ($_POST['password'] ?? '');
        $p2 = (string) ($_POST['password2'] ?? '');
        $error = admin_password_problem($p1, $p2);

        if ($error === '') {
            admin_password_set($p1);
            login_attempts_clear();
            session_regenerate_id(true);
            $notice = 'Password changed.';
        }
    } else {
        $error = 'Unknown action.';
    }
}

$MIN      = ADMIN_PASSWORD_MIN;
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Account — AXION Global Admin</title>
<meta name="robots" content="noindex, nofollow">
<link rel="stylesheet" href="admin.css">
</head>
<body>

<div class="topbar">
  <div class="topbar__brand">AXION <span>GLOBAL</span> &nbsp;Admin</div>
  <div class="topbar__right">
    <a class="topbar__link" href="index.php">Leads</a>
    <a class="topbar__link" href="logout.php">Sign out</a>
  </div>
</div>

<div class="auth-wrap" style="min-height:auto;padding-top:36px;">
  <div class="auth-card">

    <div class="auth-sub" style="margin-bottom:18px;">Account settings</div>

    <?php if ($error !== ''): ?>
      <div class="alert alert--bad"><?= h($error) ?></div>
    <?php elseif ($notice !== ''): ?>
      <div class="alert alert--good"><?= h($notice) ?></div>
    <?php endif; ?>

    <h3 style="font-size:15px;color:#0B1B33;margin:0 0 12px;">Change password</h3>

    <form method="post" autocomplete="off">
      <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
      <input type="hidden" name="action" value="password">

      <label class="field">
        <span>Current password</span>
        <input type="password" name="current" required>
      </label>

      <label class="field">
        <span>New password</span>
        <input type="password" name="password" required minlength="<?= $MIN ?>">
      </label>

      <label class="field">
        <span>Confirm new password</span>
        <input type="password" name="password2" required minlength="<?= $MIN ?>">
      </label>

      <button type="submit" class="btn btn--full">Change password</button>
    </form>


    <h3 style="font-size:15px;color:#0B1B33;margin:0 0 12px;">Change password</h3>

    <form method="post" autocomplete="off">
      <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
      <input type="hidden" name="action" value="password">

      <label class="field">
        <span>Current password</span>
        <input type="password" name="current" required>
      </label>

      <label class="field">
        <span>New password</span>
        <input type="password" name="password" required minlength="<?= $MIN ?>">
      </label>

      <label class="field">
        <span>Confirm new password</span>
        <input type="password" name="password2" required minlength="<?= $MIN ?>">
      </label>

      <button type="submit" class="btn btn--full">Change password</button>
    </form>

    <?php if ($mailOk): ?>
    <hr style="border:0;border-top:1px solid #E6E7EB;margin:28px 0;">

    <h3 style="font-size:15px;color:#0B1B33;margin:0 0 8px;">Recovery email</h3>

    <p style="font-size:12.5px;color:#5C6270;line-height:1.6;margin:0 0 14px;">
      "Forgot password?" sends a reset link here.
      <?php if (!$mailOk): ?>
        <br><strong style="color:#A13228;">Email sending is not set up on this server yet</strong>,
        so links cannot be sent for now. Use the file method shown on the
        Forgot password page instead.
      <?php endif; ?>
    </p>

    <form method="post" autocomplete="off">
      <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
      <input type="hidden" name="action" value="recovery">

      <label class="field">
        <span>Recovery email</span>
        <input type="email" name="email" value="<?= h($recovery) ?>" placeholder="you@example.com">
      </label>

      <label class="field">
        <span>Current password</span>
        <input type="password" name="current" required>
      </label>

      <button type="submit" class="btn btn--ghost btn--full">Save recovery email</button>
    </form>

    <?php endif; ?>

    <p class="note"><a href="index.php" style="color:#8A8F99;">&larr; Back to leads</a></p>

  </div>
</div>

</body>
</html>
