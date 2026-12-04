<?php
function base32_encode_str(string $bin): string {
    $alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split($bin) as $c) { $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT); }
    $out = '';
    foreach (str_split($bits, 5) as $chunk) { $out .= $alpha[bindec(str_pad($chunk, 5, '0'))]; }
    return $out;
}
function base32_decode_str(string $s): string {
    $alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split(strtoupper($s)) as $c) {
        $p = strpos($alpha, $c);
        if ($p === false) continue;
        $bits .= str_pad(decbin($p), 5, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 8) as $b) { if (strlen($b) === 8) $out .= chr(bindec($b)); }
    return $out;
}
function totp_new_secret(): string { return base32_encode_str(random_bytes(20)); }
function totp_at(string $secret, int $counter): string {
    $hash = hash_hmac('sha1', pack('J', $counter), base32_decode_str($secret), true);
    $o = ord($hash[19]) & 0x0F;
    $bin = ((ord($hash[$o]) & 0x7F) << 24) | ((ord($hash[$o+1]) & 0xFF) << 16)
         | ((ord($hash[$o+2]) & 0xFF) << 8) | (ord($hash[$o+3]) & 0xFF);
    return str_pad((string)($bin % 1000000), 6, '0', STR_PAD_LEFT);
}
function totp_verify(string $secret, string $code, ?int $lastCounter): ?int {
    $now = intdiv(time(), 30);
    for ($i = -1; $i <= 1; $i++) {
        $c = $now + $i;
        if ($lastCounter !== null && $c <= $lastCounter) continue;
        if (hash_equals(totp_at($secret, $c), $code)) return $c;
    }
    return null;
}
function totp_uri(string $secret, string $email): string {
    return 'otpauth://totp/' . rawurlencode('SecureAuth:' . $email)
         . '?secret=' . $secret . '&issuer=SecureAuth&algorithm=SHA1&digits=6&period=30';
}
// Returns 'ok', 'bad' or 'locked'. Locks for 5 minutes after 5 wrong codes.
function totp_attempt(PDO $pdo, array $user, string $code): string {
    if (!empty($user['totp_locked_until']) && strtotime($user['totp_locked_until'] . ' UTC') > time()) {
        return 'locked';
    }
    $last = $user['totp_last_counter'] !== null ? (int)$user['totp_last_counter'] : null;
    $c = totp_verify((string)$user['totp_secret'], $code, $last);
    if ($c === null) {
        $fails = (int)$user['totp_failed_attempts'] + 1;
        if ($fails >= 5) {
            $pdo->prepare('UPDATE users SET totp_failed_attempts = 0, totp_locked_until = ? WHERE id = ?')
                ->execute([gmdate('Y-m-d H:i:s', time() + 300), $user['id']]);
            return 'locked';
        }
        $pdo->prepare('UPDATE users SET totp_failed_attempts = ? WHERE id = ?')->execute([$fails, $user['id']]);
        return 'bad';
    }
    // Atomic: only the first request to use this 30-second code wins, even when
    // two requests with the same code arrive at the same moment.
    $upd = $pdo->prepare('UPDATE users SET totp_last_counter = ?, totp_failed_attempts = 0, totp_locked_until = NULL
                          WHERE id = ? AND (totp_last_counter IS NULL OR totp_last_counter < ?)');
    $upd->execute([$c, $user['id'], $c]);
    if ($upd->rowCount() !== 1) return 'bad';
    return 'ok';
}