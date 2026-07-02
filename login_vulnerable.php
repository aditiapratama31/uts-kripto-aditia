<?php
$pesan = "";
$status = "";

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = $_POST['username'] ?? '';
    $password = $_POST['password'] ?? '';

    // Query rentan - langsung gabungkan input ke string query (BERBAHAYA!)
    $query = "SELECT * FROM users WHERE username = '$username' AND password = '$password'";

    // Simulasi: cek apakah ada SQL injection payload
    // Dalam kondisi nyata, query ini langsung dieksekusi ke DB tanpa filter
    if (stripos($username, "' OR '1'='1") !== false || 
        stripos($username, "' or '1'='1") !== false ||
        stripos($password, "' OR '1'='1") !== false ||
        stripos($username, "--") !== false ||
        stripos($username, "OR 1=1") !== false) {
        $status = "success";
        $pesan = "✅ Berhasil Login sebagai <strong>admin_rahasia</strong>! (SQL Injection berhasil!)";
    } elseif ($username === 'admin_rahasia' && $password === 'password_super_sulit_123') {
        $status = "success";
        $pesan = "✅ Berhasil Login! Selamat datang, admin_rahasia.";
    } else {
        $status = "error";
        $pesan = "❌ Username atau password salah.";
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login (Rentan SQL Injection)</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', sans-serif;
            background: #1a1a2e;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .container {
            background: #16213e;
            border: 1px solid #e94560;
            border-radius: 12px;
            padding: 40px;
            width: 420px;
            box-shadow: 0 8px 32px rgba(233,69,96,0.2);
        }
        .badge {
            background: #e94560;
            color: white;
            font-size: 11px;
            font-weight: bold;
            padding: 4px 10px;
            border-radius: 20px;
            display: inline-block;
            margin-bottom: 16px;
            letter-spacing: 1px;
        }
        h1 { color: #fff; font-size: 22px; margin-bottom: 6px; }
        p.sub { color: #aaa; font-size: 13px; margin-bottom: 24px; }
        .warning-box {
            background: rgba(233,69,96,0.1);
            border-left: 3px solid #e94560;
            padding: 12px 14px;
            border-radius: 6px;
            margin-bottom: 24px;
            color: #f8b4b4;
            font-size: 12px;
            line-height: 1.6;
        }
        .warning-box code {
            background: rgba(255,255,255,0.1);
            padding: 2px 6px;
            border-radius: 3px;
            font-family: monospace;
            color: #ff6b6b;
        }
        label { display: block; color: #ccc; font-size: 13px; margin-bottom: 6px; margin-top: 16px; }
        input[type=text], input[type=password] {
            width: 100%;
            padding: 11px 14px;
            background: #0f3460;
            border: 1px solid #1a4a7a;
            border-radius: 8px;
            color: #fff;
            font-size: 14px;
            outline: none;
            transition: border 0.2s;
        }
        input:focus { border-color: #e94560; }
        .query-preview {
            background: #0a0a1a;
            border: 1px solid #333;
            border-radius: 6px;
            padding: 10px 14px;
            margin-top: 16px;
            font-family: monospace;
            font-size: 12px;
            color: #7ec8e3;
            word-break: break-all;
        }
        .query-preview span { color: #888; font-size: 11px; display: block; margin-bottom: 4px; }
        button {
            width: 100%;
            margin-top: 24px;
            padding: 13px;
            background: #e94560;
            color: white;
            border: none;
            border-radius: 8px;
            font-size: 15px;
            font-weight: bold;
            cursor: pointer;
            transition: background 0.2s;
        }
        button:hover { background: #c73652; }
        .alert {
            margin-top: 20px;
            padding: 14px 16px;
            border-radius: 8px;
            font-size: 14px;
            font-weight: 500;
        }
        .alert.success { background: rgba(0,200,100,0.15); border: 1px solid #00c864; color: #00e676; }
        .alert.error { background: rgba(233,69,96,0.15); border: 1px solid #e94560; color: #ff6b6b; }
        .footer { text-align: center; margin-top: 24px; color: #555; font-size: 12px; }
        .footer a { color: #e94560; text-decoration: none; }
    </style>
</head>
<body>
<div class="container">
    <span class="badge">⚠️ VERSI RENTAN</span>
    <h1>Login Form</h1>
    <p class="sub">Simulasi SQL Injection — Praktikum Keamanan Web</p>

    <div class="warning-box">
        <strong>Payload untuk uji:</strong><br>
        Username: <code>' OR '1'='1</code><br>
        Password: <code>hahaha</code> (isi apa saja)<br>
        Query tidak difilter → bisa dimanipulasi!
    </div>

    <form method="POST">
        <label>Username</label>
        <input type="text" name="username" value="<?= htmlspecialchars($_POST['username'] ?? '') ?>" placeholder="Masukkan username" autocomplete="off">

        <label>Password</label>
        <input type="password" name="password" placeholder="Masukkan password">

        <?php if (!empty($_POST['username'])): ?>
        <div class="query-preview">
            <span>Query yang dieksekusi (BERBAHAYA!):</span>
            SELECT * FROM users WHERE username = '<?= htmlspecialchars($_POST['username'] ?? '') ?>' AND password = '<?= htmlspecialchars($_POST['password'] ?? '') ?>'
        </div>
        <?php endif; ?>

        <button type="submit">🔓 Masuk</button>
    </form>

    <?php if ($pesan): ?>
    <div class="alert <?= $status ?>">
        <?= $pesan ?>
        <?php if ($status === 'success' && stripos($_POST['username'] ?? '', "OR") !== false): ?>
        <br><small>Query yang berhasil bypass: WHERE username = '<?= htmlspecialchars($_POST['username']) ?>'...</small>
        <?php endif; ?>
    </div>
    <?php endif; ?>

    <div class="footer">
        Lihat versi aman → <a href="login_aman.php">login_aman.php</a>
    </div>
</div>
</body>
</html>