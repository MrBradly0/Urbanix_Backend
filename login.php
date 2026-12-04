<?php
require __DIR__ . '/cors.php';
require __DIR__ . '/db.php';
require __DIR__ . '/totp.php';
header('Content-Type: application/json; charset=utf-8');

function respond(int $s, array $d): void { http_response_code($s); echo json_encode($d); exit; }

if ($_SERVER['REQUEST_METHOD'] !== 'POST') respond(405, ['success' => false, 'message' => 'POST requests only.']);
$data = json_decode(file_get_contents('php://input'), true);
if (!is_array($data)) respond(400, ['success' => false, 'message' => 'Invalid JSON.']);

$email = is_string($data['email'] ?? null) ? strtolower(trim($data['email'])) : '';
$password = $data['password'] ?? '';
$code = is_scalar($data['code'] ?? null) ? trim((string)$data['code']) : '';

if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 190 || !is_string($password) || $password === '') {
    respond(422, ['success' => false, 'message' => 'Enter a valid email and password.']);
}

// ---- Password brute-force protection: 5 failures per account per 15 minutes ----
function login_recent_failures(PDO $pdo, string $email): int {
    $sql = 'SELECT COUNT(*) FROM login_attempts
            WHERE email = ? AND attempted_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 15 MINUTE)';
    try {
        $s = $pdo->prepare($sql);
        $s->execute([$email]);
    } catch (PDOException $e) {
        if ($e->getCode() !== '42S02') throw $e;   // table missing: create it once, then retry
        $pdo->exec('CREATE TABLE IF NOT EXISTS login_attempts (
                        id BIGINT AUTO_INCREMENT PRIMARY KEY,
                        email VARCHAR(190) NOT NULL,
                        attempted_at DATETIME NOT NULL,
                        INDEX idx_login_attempts_email (email, attempted_at)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci');
        $s = $pdo->prepare($sql);
        $s->execute([$email]);
    }
    return (int)$s->fetchColumn();
}
function login_record_failure(PDO $pdo, string $email): void {
    $pdo->prepare('INSERT INTO login_attempts (email, attempted_at) VALUES (?, UTC_TIMESTAMP())')->execute([$email]);
}

try {
    // Housekeeping: drop expired sessions and old attempt records.
    $pdo->exec('DELETE FROM auth_tokens WHERE expires_at < UTC_TIMESTAMP()');
    try { $pdo->exec('DELETE FROM login_attempts WHERE attempted_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 DAY)'); } catch (PDOException $e) { /* created on first failure check */ }

    if (login_recent_failures($pdo, $email) >= 5) {
        header('Retry-After: 900');
        respond(429, ['success' => false, 'message' => 'Too many failed sign-in attempts. Try again in 15 minutes.']);
    }

    $stmt = $pdo->prepare('SELECT id, full_name, email, password_hash, role, totp_secret, totp_enabled,
                                  totp_last_counter, totp_failed_attempts, totp_locked_until
                           FROM users WHERE email = ? LIMIT 1');
    $stmt->execute([$email]);
    $user = $stmt->fetch();

    if (!$user) {
        password_hash($password, PASSWORD_DEFAULT);   // same cost as a real check: no timing leak
        login_record_failure($pdo, $email);
        respond(401, ['success' => false, 'message' => 'Incorrect email or password.']);
    }
    if (!password_verify($password, $user['password_hash'])) {
        login_record_failure($pdo, $email);
        respond(401, ['success' => false, 'message' => 'Incorrect email or password.']);
    }
    $pdo->prepare('DELETE FROM login_attempts WHERE email = ?')->execute([$email]);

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