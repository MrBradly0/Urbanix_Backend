<?php
require __DIR__ . '/cors.php';
require __DIR__ . '/db.php';
require __DIR__ . '/totp.php';
header('Content-Type: application/json; charset=utf-8');

function respond(int $s, array $d): void { http_response_code($s); echo json_encode($d); exit; }

if ($_SERVER['REQUEST_METHOD'] !== 'POST') respond(405, ['success' => false, 'message' => 'POST requests only.']);
$data = json_decode(file_get_contents('php://input'), true);
if (!is_array($data)) respond(400, ['success' => false, 'message' => 'Invalid JSON.']);

$fullName = is_string($data['full_name'] ?? null) ? trim($data['full_name']) : '';
$email = is_string($data['email'] ?? null) ? strtolower(trim($data['email'])) : '';
$password = $data['password'] ?? '';
// Public sign-up always creates a normal user. Any role sent by the client is
// ignored; an administrator promotes accounts later from the admin panel.
$role = 'user';

if ($fullName === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || !is_string($password)
    || strlen($password) < 8 || strlen($password) > 1024) {
    respond(422, ['success' => false, 'message' => 'Enter a name, valid email, and password of 8 to 1024 characters.']);
}

try {
    $check = $pdo->prepare('SELECT id, totp_enabled FROM users WHERE email = ? LIMIT 1');
    $check->execute([$email]);
    $row = $check->fetch();
    if ($row) {
        $msg = ((int)$row['totp_enabled'] === 0)
            ? 'This email is registered but 2FA setup was not finished. Sign in to finish setup.'
            : 'Email is already registered.';
        respond(409, ['success' => false, 'message' => $msg]);
    }

    $secret = totp_new_secret();
    $pdo->prepare('INSERT INTO users (full_name, email, password_hash, role, email_verified, totp_secret, totp_enabled)
                   VALUES (?, ?, ?, ?, 1, ?, 0)')
        ->execute([$fullName, $email, password_hash($password, PASSWORD_DEFAULT), $role, $secret]);

    respond(201, [
        'success' => true,
        'message' => 'Account created. Link your authenticator app to finish.',
        'email' => $email,
        'secret' => $secret,
        'otpauth_uri' => totp_uri($secret, $email),
    ]);
} catch (Throwable $e) {
    error_log('Registration error: ' . $e->getMessage());
    if ($e instanceof PDOException && $e->getCode() === '23000') {
        respond(409, ['success' => false, 'message' => 'Email is already registered.']);
    }
    respond(500, ['success' => false, 'message' => 'Registration failed. Please try again.']);
}