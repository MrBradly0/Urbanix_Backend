<?php
require __DIR__ . '/cors.php';
header('Content-Type: application/json; charset=utf-8');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'POST requests only.']);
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
    $stmt = $pdo->prepare('DELETE FROM auth_tokens WHERE token_hash = ?');
    $stmt->execute([hash('sha256', $token)]);

    echo json_encode([
        'success' => true,
        'message' => 'Signed out successfully.'
    ]);
} catch (PDOException $e) {
    error_log($e->getMessage());
    http_response_code(500);
    echo json_encode([
        'success' => false,
        'message' => 'Could not end the session. Please try again.'
    ]);
}
