<?php
/* =========================================================
   Forgot password.

   Two ways back in:
     1. Emailed link to the recovery email — only when SMTP
        is configured and a recovery email has been saved.
     2. Reset file — create storage/reset-admin.txt in the
        hosting file manager. Needs no email at all.

   Either one leads to the same "choose a new password" form.
   ========================================================= */

declare(strict_types=1);

require_once __DIR__ . '/_auth.php';

if (!admin_password_is_set()) {
    header('Location: setup.php');
    exit;
}

$error  = '';
$notice = '';
$MIN    = ADMIN_PASSWORD_MIN;

$token     = (string) ($_GET['token'] ?? $_POST['token'] ?? '');
$viaToken  = $token !== '' && admin_reset_token_valid($token);
$fileState = admin_reset_file_state();
$viaFile   = $fileState === 'ok';
$canReset  = $viaToken || $viaFile;

$method = ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' ? (string) ($_POST['action'] ?? '') : '';

if ($method !== '' && !csrf_check()) {
    $error  = 'Your session expired. Please try again.';
    $method = '';
}

/* ---- Choose a new password ---- */
if ($method === 'reset') {
    if (!$canReset) {
        $error = 'This reset is no longer valid. Start again below.';
    } else {
        $p1 = (string) ($_POST['password'] ?? '');
        $p2 = (string) ($_POST['password2'] ?? '');
        $error = admin_password_problem($p1, $p2);

        if ($error === '') {
            admin_password_set($p1);   /* also kills any emailed link */
            if ($viaFile) {
                admin_reset_file_consume();
            }
            login_attempts_clear();
            admin_log_in();
            header('Location: index.php');
            exit;
        }
    }
}

/* ---- Email me a reset link ---- */
if ($method === 'send') {
    if (login_is_locked()) {
        $error = 'Too many requests. Try again in ' . LOGIN_LOCKOUT_MINUTES . ' minutes.';
    } else {
        /* Counts against the same limit as wrong passwords, so this
           cannot be used to flood the recovery inbox. */
        login_attempt_record();

        $to = admin_recovery_email();

        if (!admin_mail_available() || $to === '') {
            $error = 'Email reset is not available on this site yet. Use the file method below.';
        } else {
            $link = (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off' ? 'https' : 'http')
                  . '://' . ($_SERVER['HTTP_HOST'] ?? 'www.axionglobal-pk.com')
                  . '/admin/forgot.php?token=' . admin_reset_token_create();

            $inner = '
            <p style="margin:0 0 18px;font-size:14px;line-height:1.75;color:#5C6270;">
              Someone asked to reset the admin password for the AXION Global website.
              The link below works once and expires in ' . ADMIN_RESET_TTL_MINUTES . ' minutes.
            </p>
            <p style="margin:0 0 22px;">
              <a href="' . e($link) . '" style="display:inline-block;background:#C79A3D;color:#fff;
                 text-decoration:none;padding:12px 22px;border-radius:8px;font-weight:bold;">Choose a new password</a>
            </p>
            <p style="margin:0;font-size:12px;color:#8A8F99;">
              If you did not ask for this, ignore this email — your password stays the same.
            </p>';

            try {
                mailer()->send(
                    [MAIL_FROM, MAIL_FROM_NAME],
                    [[$to, 'AXION Global Admin']],
                    'Reset your AXION Global admin password',
                    mail_shell('Password reset', $inner)
                );
                $notice = 'A reset link has been sent to the recovery email.';
            } catch (Throwable $e) {
                admin_reset_token_clear();
                error_log('[axion] reset mail failed: ' . $e->getMessage() . mailer_transcript());
                $error = 'The email could not be sent. Use the file method below.';
            }
        }
    }
}

$mailOk = admin_mail_available() && admin_recovery_email() !== '';
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Forgot password — AXION Global</title>
<meta name="robots" content="noindex, nofollow">
<link rel="stylesheet" href="admin.css">
</head>
<body>

<div class="auth-wrap">
  <div class="auth-card">

    <div class="auth-brand">AXION <span>GLOBAL</span></div>
    <div class="auth-sub"><?= $canReset ? 'Choose a new password' : 'Forgot password' ?></div>

    <?php if ($error !== ''): ?>
      <div class="alert alert--bad"><?= h($error) ?></div>
    <?php elseif ($notice !== ''): ?>
      <div class="alert alert--good"><?= h($notice) ?></div>
    <?php endif; ?>

    <?php if ($canReset): ?>

      <form method="post" autocomplete="off">
        <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
        <input type="hidden" name="action" value="reset">
        <?php if ($viaToken): ?>
          <input type="hidden" name="token" value="<?= h($token) ?>">
        <?php endif; ?>

        <label class="field">
          <span>New password</span>
          <input type="password" name="password" required minlength="<?= $MIN ?>" autofocus>
        </label>

        <label class="field">
          <span>Confirm new password</span>
          <input type="password" name="password2" required minlength="<?= $MIN ?>">
        </label>

        <button type="submit" class="btn btn--full">Set new password &amp; sign in</button>
      </form>

    <?php else: ?>

      <?php if ($token !== ''): ?>
        <div class="alert alert--bad">That reset link has expired or was already used.</div>
      <?php endif; ?>

      <?php if ($mailOk): ?>
        <form method="post" style="margin-bottom:24px;">
          <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
          <input type="hidden" name="action" value="send">
          <button type="submit" class="btn btn--full">Email me a reset link</button>
        </form>
        <p style="font-size:12px;color:#8A8F99;text-align:center;margin:-12px 0 22px;">or, without email:</p>
      <?php endif; ?>

      <div style="font-size:12.5px;color:#5C6270;line-height:1.7;">
        <strong style="color:#0B1B33;">Reset using your hosting file manager</strong>
        <ol style="margin:8px 0 0 18px;padding:0;">
          <li>Open the hosting file manager.</li>
          <li>Go to the <code>storage</code> folder of this site.</li>
          <li>Create a new empty file named <code>reset-admin.txt</code>.</li>
          <li>Come back here and reload this page within <?= ADMIN_RESET_FILE_TTL_MINUTES ?> minutes.</li>
        </ol>
        <?php if ($fileState === 'stale'): ?>
          <div class="alert alert--bad" style="margin-top:12px;">The reset file is older than <?= ADMIN_RESET_FILE_TTL_MINUTES ?> minutes. Delete it and create it again.</div>
        <?php elseif ($fileState === 'used'): ?>
          <div class="alert alert--bad" style="margin-top:12px;">That reset file was already used. Delete it and create a new one.</div>
        <?php endif; ?>
      </div>

    <?php endif; ?>

    <p class="note"><a href="login.php" style="color:#8A8F99;">&larr; Back to sign in</a></p>

  </div>
</div>

</body>
</html>
