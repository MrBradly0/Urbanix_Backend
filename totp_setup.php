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
$code = trim((string)($data['code'] ?? ''));
if (!filter_var($email, FILTER_VALIDATE_EMAIL) || !preg_match('/^\d{6}$/', $code)) {
    respond(422, ['success' => false, 'message' => 'Enter the 6-digit code from your authenticator app.']);
}

try {
    $stmt = $pdo->prepare('SELECT id, totp_secret, totp_enabled, totp_last_counter, totp_failed_attempts, totp_locked_until
                           FROM users WHERE email = ? LIMIT 1');
    $stmt->execute([$email]);
    $user = $stmt->fetch();
    if (!$user || (int)$user['totp_enabled'] === 1 || empty($user['totp_secret'])) {
        respond(400, ['success' => false, 'message' => 'Setup is not available for this account.']);
    }
    $r = totp_attempt($pdo, $user, $code);
    if ($r === 'locked') respond(429, ['success' => false, 'message' => 'Too many wrong codes. Try again in 5 minutes.']);
    if ($r !== 'ok') respond(401, ['success' => false, 'message' => 'Incorrect code. Check your phone clock is automatic and try the next code.']);

    $pdo->prepare('UPDATE users SET totp_enabled = 1, totp_last_counter = NULL WHERE id = ?')->execute([$user['id']]);
    respond(200, ['success' => true, 'message' => 'Authenticator linked. You can now sign in.']);
} catch (Throwable $e) {
    error_log('TOTP setup error: ' . $e->getMessage());
    respond(500, ['success' => false, 'message' => 'Setup failed. Please try again.']);
}