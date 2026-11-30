<?php
require __DIR__ . '/cors.php';
require __DIR__ . '/db.php';
require __DIR__ . '/totp.php';
require __DIR__ . '/admin_auth.php';
header('Content-Type: application/json; charset=utf-8');

const ROLES = ['admin', 'manager', 'auditor', 'user'];

try {
    $admin = require_admin($pdo);

    if ($_SERVER['REQUEST_METHOD'] === 'GET') {
        $rows = $pdo->query('SELECT id, full_name, email, role, totp_enabled FROM users ORDER BY id')->fetchAll();
        echo json_encode(['success' => true, 'users' => $rows, 'roles' => ROLES, 'me' => $admin['id']]);
        exit;
    }
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') admin_fail(405, 'GET or POST only.');

    $d = json_decode(file_get_contents('php://input'), true);
    if (!is_array($d)) admin_fail(400, 'Invalid JSON.');
    $action = (string)($d['action'] ?? '');
    $id = (int)($d['id'] ?? 0);

    $st = $pdo->prepare('SELECT id, email, role FROM users WHERE id = ?');
    $st->execute([$id]);
    $target = $st->fetch();
    if (!$target) admin_fail(404, 'User not found.');

    $adminCount = (int)$pdo->query("SELECT COUNT(*) FROM users WHERE role = 'admin'")->fetchColumn();
    $isSelf = (string)$target['id'] === (string)$admin['id'];

    if ($action === 'set_role') {
        $role = (string)($d['role'] ?? '');
        if (!in_array($role, ROLES, true)) admin_fail(422, 'Invalid role.');
        if ($isSelf) admin_fail(409, 'You cannot change your own role.');
        if ($target['role'] === 'admin' && $role !== 'admin' && $adminCount <= 1) {
            admin_fail(409, 'You cannot remove the last administrator.');
        }
        try {
            $pdo->prepare('UPDATE users SET role = ? WHERE id = ?')->execute([$role, $id]);
        } catch (PDOException $e) {
            error_log('Role update: ' . $e->getMessage());
            admin_fail(409, 'The database does not accept that role value.');
        }
        echo json_encode(['success' => true, 'message' => 'Role updated.']);
    } elseif ($action === 'reset_2fa') {
        $pdo->prepare('UPDATE users SET totp_secret = ?, totp_enabled = 0, totp_last_counter = NULL,
                       totp_failed_attempts = 0, totp_locked_until = NULL WHERE id = ?')
            ->execute([totp_new_secret(), $id]);
        $pdo->prepare('DELETE FROM auth_tokens WHERE user_id = ?')->execute([(string)$id]);
        echo json_encode(['success' => true, 'message' => '2FA reset. They will set up a new authenticator at next sign-in.']);
    } elseif ($action === 'delete') {
        if ($isSelf) admin_fail(409, 'You cannot delete your own account.');
        if ($target['role'] === 'admin' && $adminCount <= 1) admin_fail(409, 'You cannot delete the last administrator.');
        $pdo->prepare('DELETE FROM auth_tokens WHERE user_id = ?')->execute([(string)$id]);
        $pdo->prepare('DELETE FROM users WHERE id = ?')->execute([$id]);
        echo json_encode(['success' => true, 'message' => 'User deleted.']);
    } else {
        admin_fail(422, 'Unknown action.');
    }
} catch (Throwable $e) {
    error_log('Admin users error: ' . $e->getMessage());
    admin_fail(500, 'Something went wrong. Please try again.');
}