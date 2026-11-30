<?php
function admin_fail(int $s, string $m): void {
    http_response_code($s);
    echo json_encode(['success' => false, 'message' => $m]);
    exit;
}
function admin_bearer(): ?string {
    $h = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
    if ($h === '' && function_exists('getallheaders')) {
        foreach (getallheaders() as $k => $v) {
            if (strcasecmp($k, 'Authorization') === 0) $h = $v;
        }
    }
    if (!preg_match('/^Bearer\s+([a-f0-9]{64})$/i', trim($h), $m)) return null;
    return strtolower($m[1]);
}
function require_admin(PDO $pdo): array {
    $t = admin_bearer();
    if ($t === null) admin_fail(401, 'A valid session is required.');
    $s = $pdo->prepare('SELECT u.id, u.full_name, u.email, u.role
                        FROM auth_tokens t INNER JOIN users u ON u.id = t.user_id
                        WHERE t.token_hash = ? AND t.expires_at > UTC_TIMESTAMP() LIMIT 1');
    $s->execute([hash('sha256', $t)]);
    $u = $s->fetch();
    if (!$u) admin_fail(401, 'Your session has expired. Please sign in again.');
    if ($u['role'] !== 'admin') admin_fail(403, 'Administrator access required.');
    return $u;
}