<?php
$allowedOrigins = [
    'http://localhost:8081',
    'http://localhost:8082',
    'http://localhost:19006',
    'http://127.0.0.1:8081',
    'http://127.0.0.1:8082',
    'http://127.0.0.1:19006'
];

$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
$extra = array_filter(array_map('trim', explode(',', (string)getenv('ALLOWED_ORIGINS'))));
$allowedOrigins = array_merge($allowedOrigins, $extra);

if (in_array($origin, $allowedOrigins, true)) {
    header("Access-Control-Allow-Origin: $origin");
    header('Vary: Origin');
}

// Responses can contain tokens and 2FA secrets: never let browsers/proxies cache them.
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Accept, Authorization');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}
