<?php
/* =========================================================
   Admin session, CSRF and login throttling.
   Every admin page includes this first.
   ========================================================= */

declare(strict_types=1);

require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/db.php';
require_once __DIR__ . '/../includes/mailer.php';

const ADMIN_PASSWORD_KEY = 'admin_password_hash';

session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'httponly' => true,
    'samesite' => 'Lax',
    'secure'   => COOKIE_SECURE,
]);
session_name('AXIONADM');
session_start();

header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: same-origin');

function h(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/* ---------------------------------------------------------
   Password storage
   --------------------------------------------------------- */

function admin_password_is_set(): bool
{
    return setting_get(ADMIN_PASSWORD_KEY) !== null;
}

function admin_password_set(string $plain): void
{
    setting_set(ADMIN_PASSWORD_KEY, password_hash($plain, PASSWORD_DEFAULT));

    /* Any reset link still outstanding was issued for the old password. */
    admin_reset_token_clear();
}

const ADMIN_PASSWORD_MIN = 10;

/** Returns an error message, or '' when the new password is acceptable. */
function admin_password_problem(string $p1, string $p2): string
{
    if (mb_strlen($p1) < ADMIN_PASSWORD_MIN) {
        return 'Use at least ' . ADMIN_PASSWORD_MIN . ' characters.';
    }
    if ($p1 !== $p2) {
        return 'The two passwords do not match.';
    }
    return '';
}

/* ---------------------------------------------------------
   Recovery email
   --------------------------------------------------------- */

const ADMIN_RECOVERY_EMAIL_KEY = 'admin_recovery_email';

function admin_recovery_email(): string
{
    return (string) (setting_get(ADMIN_RECOVERY_EMAIL_KEY) ?? '');
}

function admin_recovery_email_set(string $email): void
{
    setting_set(ADMIN_RECOVERY_EMAIL_KEY, $email);
}

/** True when SMTP has a password, i.e. the site can actually send mail. */
function admin_mail_available(): bool
{
    return function_exists('smtp_password') && smtp_password() !== '';
}

/* ---------------------------------------------------------
   Emailed reset links

   Only a hash of the token is stored, so reading the database
   does not hand anyone a working link. One link at a time; it
   expires after 30 minutes and dies on first use.
   --------------------------------------------------------- */

const ADMIN_RESET_TOKEN_KEY   = 'admin_reset_token';
const ADMIN_RESET_TTL_MINUTES = 30;

function admin_reset_token_create(): string
{
    $token   = bin2hex(random_bytes(32));
    $expires = time() + ADMIN_RESET_TTL_MINUTES * 60;
    setting_set(ADMIN_RESET_TOKEN_KEY, hash('sha256', $token) . ':' . $expires);

    return $token;
}

function admin_reset_token_valid(string $token): bool
{
    $stored = setting_get(ADMIN_RESET_TOKEN_KEY);
    if ($stored === null || $token === '' || !str_contains($stored, ':')) {
        return false;
    }
    [$hash, $expires] = explode(':', $stored, 2);

    return time() <= (int) $expires && hash_equals($hash, hash('sha256', $token));
}

function admin_reset_token_clear(): void
{
    try {
        db()->prepare('DELETE FROM settings WHERE k = ?')->execute([ADMIN_RESET_TOKEN_KEY]);
    } catch (Throwable $e) {
        error_log('[axion] reset token clear failed: ' . $e->getMessage());
    }
}

/* ---------------------------------------------------------
   Reset by file — works with no email at all

   Whoever can create a file in storage/ through the hosting
   file manager controls the site anyway, so that is proof
   enough. The file must be fresh, and each file works once:
   it is deleted after use, and if the host will not let PHP
   delete it, its timestamp is remembered so it cannot be
   replayed.
   --------------------------------------------------------- */

const ADMIN_RESET_FILE            = __DIR__ . '/../storage/reset-admin.txt';
const ADMIN_RESET_FILE_USED_KEY   = 'admin_reset_file_used';
const ADMIN_RESET_FILE_TTL_MINUTES = 30;

function admin_reset_file_state(): string
{
    clearstatcache(true, ADMIN_RESET_FILE);

    if (!is_file(ADMIN_RESET_FILE)) {
        return 'missing';
    }

    $mtime = (int) filemtime(ADMIN_RESET_FILE);

    if ((string) $mtime === (string) (setting_get(ADMIN_RESET_FILE_USED_KEY) ?? '')) {
        return 'used';
    }
    if (time() - $mtime > ADMIN_RESET_FILE_TTL_MINUTES * 60) {
        return 'stale';
    }
    return 'ok';
}

function admin_reset_file_consume(): void
{
    clearstatcache(true, ADMIN_RESET_FILE);
    if (is_file(ADMIN_RESET_FILE)) {
        setting_set(ADMIN_RESET_FILE_USED_KEY, (string) (int) filemtime(ADMIN_RESET_FILE));
        @unlink(ADMIN_RESET_FILE);
    }
}

function admin_password_verify(string $plain): bool
{
    $hash = setting_get(ADMIN_PASSWORD_KEY);
    return $hash !== null && password_verify($plain, $hash);
}

/* ---------------------------------------------------------
   Session state
   --------------------------------------------------------- */

function admin_is_logged_in(): bool
{
    return !empty($_SESSION['admin_ok']);
}

function admin_log_in(): void
{
    session_regenerate_id(true);
    $_SESSION['admin_ok'] = true;
    $_SESSION['admin_since'] = time();
}

function admin_log_out(): void
{
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
    }
    session_destroy();
}

/* Guard: call at the top of any protected page. */
function require_admin(): void
{
    if (!admin_password_is_set()) {
        header('Location: setup.php');
        exit;
    }
    if (!admin_is_logged_in()) {
        header('Location: login.php');
        exit;
    }
}

/* ---------------------------------------------------------
   CSRF
   --------------------------------------------------------- */

function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

function csrf_check(): bool
{
    $sent = $_POST['csrf'] ?? '';
    return is_string($sent)
        && !empty($_SESSION['csrf'])
        && hash_equals($_SESSION['csrf'], $sent);
}

/* ---------------------------------------------------------
   Login throttling
   --------------------------------------------------------- */

function client_ip(): string
{
    return (string) ($_SERVER['REMOTE_ADDR'] ?? '');
}

function login_attempts_recent(): int
{
    $since = date('Y-m-d H:i:s', time() - LOGIN_LOCKOUT_MINUTES * 60);
    $stmt = db()->prepare('SELECT COUNT(*) AS c FROM login_attempts WHERE ip = ? AND created_at >= ?');
    $stmt->execute([client_ip(), $since]);

    return (int) ($stmt->fetch()['c'] ?? 0);
}

function login_attempt_record(): void
{
    db()->prepare('INSERT INTO login_attempts (ip, created_at) VALUES (?, ?)')
        ->execute([client_ip(), date('Y-m-d H:i:s')]);
}

function login_attempts_clear(): void
{
    db()->prepare('DELETE FROM login_attempts WHERE ip = ?')->execute([client_ip()]);
}

function login_is_locked(): bool
{
    return login_attempts_recent() >= LOGIN_MAX_ATTEMPTS;
}
