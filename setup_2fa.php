<?php
if (PHP_SAPI !== 'cli') { http_response_code(403); exit; }
require __DIR__ . '/db.php';
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

$cols = [
    'totp_secret'          => 'VARCHAR(64) NULL',
    'totp_enabled'         => 'TINYINT(1) NOT NULL DEFAULT 0',
    'totp_last_counter'    => 'BIGINT NULL',
    'totp_failed_attempts' => 'INT NOT NULL DEFAULT 0',
    'totp_locked_until'    => 'DATETIME NULL',
];
foreach ($cols as $name => $def) {
    $has = $pdo->query("SHOW COLUMNS FROM users LIKE '$name'")->fetch();
    if (!$has) { $pdo->exec("ALTER TABLE users ADD COLUMN $name $def"); echo "Added column $name\n"; }
    else { echo "Column $name already exists\n"; }
}

if (in_array('--wipe', $argv, true)) {
    $n = (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
    $pdo->exec('SET FOREIGN_KEY_CHECKS = 0');
    $pdo->exec('TRUNCATE TABLE auth_tokens');
    $pdo->exec('TRUNCATE TABLE users');
    $pdo->exec('SET FOREIGN_KEY_CHECKS = 1');
    echo "Wiped $n account(s) and all login tokens.\n";
}
echo "Done.\n";