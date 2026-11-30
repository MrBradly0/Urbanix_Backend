<?php
require __DIR__ . '/cors.php';
require __DIR__ . '/db.php';
require __DIR__ . '/totp.php';
header('Content-Type: application/json; charset=utf-8');

function respond(int $s, array $d): void { http_response_code($s); echo json_encode($d); exit; }

if ($_SERVER['REQUEST_METHOD'] !== 'POST') respond(405, ['success' => false, 'message' => 'POST requests only.']);
$data = json_decode(file_get_contents('php://input'), true);
if (!is_array($data)) respond(400, ['success' => false, 'message' => 'Invalid JSON.']);

$email = strtolower(trim($data['email'] ?? ''));
$password = $data['password'] ?? '';
$code = trim((string)($data['code'] ?? ''));

if (!filter_var($email, FILTER_VALIDATE_EMAIL) || !is_string($password) || $password === '') {
    respond(422, ['success' => false, 'message' => 'Enter a valid email and password.']);
}

try {
    $stmt = $pdo->prepare('SELECT id, full_name, email, password_hash, role, totp_secret, totp_enabled,
                                  totp_last_counter, totp_failed_attempts, totp_locked_until
                           FROM users WHERE email = ? LIMIT 1');
    $stmt->execute([$email]);
    $user = $stmt->fetch();

    if (!$user || !password_verify($password, $user['password_hash'])) {
        respond(401, ['success' => false, 'message' => 'Incorrect email or password.']);
    }

    // 2FA not linked yet: hand back the setup details (only after the password was correct)
    if ((int)$user['totp_enabled'] !== 1) {
        respond(200, [
            'success' => true,
            'requires_setup' => true,
            'email' => $user['email'],
            'secret' => $user['totp_secret'],
            'otpauth_uri' => totp_uri((string)$user['totp_secret'], $user['email']),
        ]);
    }

    // Password OK, ask for the authenticator code
    if ($code === '') respond(200, ['success' => true, 'requires_2fa' => true]);

    if (!preg_match('/^\d{6}$/', $code)) {
        respond(422, ['success' => false, 'message' => 'Enter the 6-digit code from your authenticator app.']);
    }
    $r = totp_attempt($pdo, $user, $code);
    if ($r === 'locked') respond(429, ['success' => false, 'message' => 'Too many wrong codes. Try again in 5 minutes.']);
    if ($r !== 'ok') respond(401, ['success' => false, 'message' => 'Incorrect or expired authenticator code.']);

    $token = bin2hex(random_bytes(32));
    $pdo->prepare('INSERT INTO auth_tokens (user_id, token_hash, expires_at)
                   VALUES (?, ?, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 30 DAY))')
        ->execute([(string)$user['id'], hash('sha256', $token)]);

    respond(200, [
        'success' => true,
        'message' => 'Login successful.',
        'token' => $token,
        'user' => ['id' => $user['id'], 'full_name' => $user['full_name'], 'email' => $user['email'], 'role' => $user['role']],
    ]);
} catch (Throwable $e) {
    error_log('Login error: ' . $e->getMessage());
    respond(500, ['success' => false, 'message' => 'Login failed. Please try again.']);
}