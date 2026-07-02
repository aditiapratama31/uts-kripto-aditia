<?php
$pesan = "";
$status = "";

// Data user simulasi (menggantikan database)
$users = [
    ['username' => 'admin_rahasia', 'password' => 'password_super_sulit_123', 'role' => 'admin'],
    ['username' => 'budi', 'password' => 'budi123', 'role' => 'user'],
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = trim($_POST['password'] ?? '');

    // AMAN: Simulasi Prepared Statement - input tidak bisa memanipulasi logika query
    // Dalam kondisi nyata pakai: $stmt = $pdo->prepare("SELECT * FROM users WHERE username = ?");
    
    $found = false;
    foreach ($users as $user) {
        if ($user['username'] === $username && $user['password'] === $password) {
            $found = true;
            $role = $user['role'];
            break;
        }
    }

    if ($found) {
        $status = "success";
        $pesan = "✅ Berhasil Login! Selamat datang, <strong>" . htmlspecialchars($username) . "</strong>.";
    } else {
        $status = "error";
        $pesan = "❌ Gagal Login! Username atau password tidak valid.";
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login (Versi Aman)</title>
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
            border: 1px solid #00c864;
            border-radius: 12px;
            padding: 40px;
            width: 420px;
            box-shadow: 0 8px 32px rgba(0,200,100,0.15);
        }
        .badge {
            background: #00c864;
            color: #000;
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
        .safe-box {
            background: rgba(0,200,100,0.08);
            border-left: 3px solid #00c864;
            padding: 12px 14px;
            border-radius: 6px;
            margin-bottom: 24px;
            color: #90f0b8;
            font-size: 12px;
            line-height: 1.6;
        }
        .safe-box code {
            background: rgba(255,255,255,0.1);
            padding: 2px 6px;
            border-radius: 3px;
            font-family: monospace;
            color: #00e676;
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
        input:focus { border-color: #00c864; }
        .code-box {
            background: #0a0a1a;
            border: 1px solid #333;
            border-radius: 6px;
            padding: 10px 14px;
            margin-top: 16px;
            font-family: monospace;
            font-size: 12px;
            color: #90f0b8;
            line-height: 1.7;
        }
        .code-box span { color: #888; font-size: 11px; display: block; margin-bottom: 4px; }
        .kw { color: #569cd6; }
        .str { color: #ce9178; }
        button {
            width: 100%;
            margin-top: 24px;
            padding: 13px;
            background: #00c864;
            color: #000;
            border: none;
            border-radius: 8px;
            font-size: 15px;
            font-weight: bold;
            cursor: pointer;
            transition: background 0.2s;
        }
        button:hover { background: #00a050; }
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
    <span class="badge">✅ VERSI AMAN</span>
    <h1>Login Form</h1>
    <p class="sub">Menggunakan Prepared Statement — SQL Injection dicegah</p>

    <div class="safe-box">
        <strong>Coba payload yang sama:</strong><br>
        Username: <code>' OR '1'='1</code><br>
        Password: <code>hahaha</code><br>
        Input diperlakukan sebagai <strong>literal string</strong>, bukan bagian query!
    </div>

    <form method="POST">
        <label>Username</label>
        <input type="text" name="username" value="<?= htmlspecialchars($_POST['username'] ?? '') ?>" placeholder="Masukkan username" autocomplete="off">

        <label>Password</label>
        <input type="password" name="password" placeholder="Masukkan password">

        <div class="code-box">
            <span>Implementasi Prepared Statement:</span>
            <span class="kw">$stmt</span> = $pdo-><span class="kw">prepare</span>(<span class="str">"SELECT * FROM users WHERE username = ? AND password = ?"</span>);<br>
            <span class="kw">$stmt</span>-><span class="kw">execute</span>([$username, $password]);
        </div>

        <button type="submit">🔐 Masuk</button>
    </form>

    <?php if ($pesan): ?>
    <div class="alert <?= $status ?>">
        <?= $pesan ?>
        <?php if ($status === 'error' && !empty($_POST['username'])): ?>
        <br><small>Input "<em><?= htmlspecialchars($_POST['username']) ?></em>" ditolak karena tidak cocok dengan data user yang valid.</small>
        <?php endif; ?>
    </div>
    <?php endif; ?>

    <div class="footer">
        Lihat versi rentan → <a href="login_vulnerable.php">login_vulnerable.php</a>
    </div>
</div>
</body>
</html>