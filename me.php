<?php
require __DIR__ . '/cors.php';
header('Content-Type: application/json; charset=utf-8');

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'GET requests only.']);
    exit;
}

require __DIR__ . '/auth_session.php';

$token = secureauth_bearer_token();
if ($token === null) {
    http_response_code(401);
    echo json_encode(['success' => false, 'message' => 'A valid session is required.']);
    exit;
}

require __DIR__ . '/db.php';

try {
    $stmt = $pdo->prepare(
        'SELECT u.id, u.full_name, u.email, u.role
         FROM auth_tokens t
         INNER JOIN users u ON u.id = t.user_id
         WHERE t.token_hash = ? AND t.expires_at > UTC_TIMESTAMP()
         LIMIT 1'
    );
    $stmt->execute([hash('sha256', $token)]);
    $user = $stmt->fetch();

    if (!$user) {
        http_response_code(401);
        echo json_encode(['success' => false, 'message' => 'Your session has expired.']);
        exit;
    }

    echo json_encode([
        'success' => true,
        'user' => [
            'id' => $user['id'],
            'full_name' => $user['full_name'],
            'email' => $user['email'],
            'role' => $user['role']
        ]
    ]);
} catch (PDOException $e) {
    error_log($e->getMessage());
    http_response_code(500);
    echo json_encode([
        'success' => false,
        'message' => 'Could not restore the session. Please try again.'
    ]);
}
