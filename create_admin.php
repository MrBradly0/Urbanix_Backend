<?php
if (PHP_SAPI !== 'cli') { http_response_code(403); exit; }
require __DIR__ . '/db.php';
require __DIR__ . '/totp.php';
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

$name = trim((string)getenv('ADMIN_NAME'));
$email = strtolower(trim((string)getenv('ADMIN_EMAIL')));
$pass = (string)getenv('ADMIN_PASS');
if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($pass) < 8) {
    fwrite(STDERR, "Need a name, a valid email and a password of 8+ characters.\n"); exit(1);
}
$chk = $pdo->prepare('SELECT id FROM users WHERE email = ?');
$chk->execute([$email]);
if ($chk->fetch()) { fwrite(STDERR, "That email already exists.\n"); exit(1); }

$pdo->prepare("INSERT INTO users (full_name, email, password_hash, role, email_verified, totp_secret, totp_enabled)
               VALUES (?, ?, ?, 'admin', 1, ?, 0)")
    ->execute([$name, $email, password_hash($pass, PASSWORD_DEFAULT), totp_new_secret()]);
echo "Admin created: $email\nSign in on the website; it will show the QR code to link your authenticator app.\n";