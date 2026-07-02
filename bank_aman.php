<?php
// ============================================================
// FILE: bank_aman.php — VERSI AMAN (SETELAH PATCH)
// TUJUAN: Simulasi web e-banking dengan Anti-CSRF Token
// JALANKAN DI: localhost/praktikum_csrf/bank_aman.php
// ============================================================

session_start();

// Simulasi Login
if (!isset($_SESSION['user'])) {
    $_SESSION['user']  = 'Bapak Budi';
    $_SESSION['saldo'] = 50000000;
}

// ✅ PATCH 1: Generate CSRF Token acak (64 karakter hex)
// bin2hex(random_bytes(32)) menghasilkan string kriptografis yang tidak bisa ditebak
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$notifikasi = "";

// ✅ PATCH 2: Validasi CSRF Token sebelum proses transfer
if ($_SERVER["REQUEST_METHOD"] == "POST") {

    // Ambil token yang dikirim dari form
    $token_form = $_POST['csrf_token'] ?? '';

    // hash_equals() lebih aman dari === karena tahan timing attack
    if (!hash_equals($_SESSION['csrf_token'], $token_form)) {
        // Token tidak cocok = SERANGAN CSRF TERDETEKSI!
        die("
        <!DOCTYPE html>
        <html lang='id'>
        <head>
            <meta charset='UTF-8'>
            <title>CSRF Terdeteksi!</title>
            <link href='https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@600;700;800&display=swap' rel='stylesheet'>
            <style>
                body {
                    font-family: 'Plus Jakarta Sans', sans-serif;
                    background: #0a0f1e; min-height: 100vh;
                    display: flex; align-items: center; justify-content: center;
                    padding: 2rem;
                }
                .box {
                    background: rgba(239,68,68,.08);
                    border: 2px solid rgba(239,68,68,.3);
                    border-radius: 16px; padding: 3rem 2.5rem;
                    text-align: center; max-width: 480px;
                }
                .icon { font-size: 4rem; margin-bottom: 1rem; }
                h2 { font-size: 1.5rem; color: #ef4444; margin-bottom: .75rem; }
                p { color: #94a3b8; font-size: .9rem; line-height: 1.6; margin-bottom: 1.5rem; }
                a {
                    display: inline-block; padding: .75rem 1.5rem;
                    background: #ef4444; color: #fff; border-radius: 8px;
                    text-decoration: none; font-weight: 700; font-size: .9rem;
                }
            </style>
        </head>
        <body>
            <div class='box'>
                <div class='icon'>⛔</div>
                <h2>ERROR: SERANGAN CSRF TERDETEKSI!</h2>
                <p>
                    Token CSRF tidak valid atau tidak ditemukan.<br>
                    Request ini bukan berasal dari form resmi bank.<br>
                    <strong>Akses ditolak. Saldo aman.</strong>
                </p>
                <a href='bank_aman.php'>← Kembali ke Bank</a>
            </div>
        </body>
        </html>
        ");
    }

    // Token Valid! Lanjutkan proses transfer
    $tujuan = $_POST['rekening_tujuan'] ?? '';
    $jumlah = (int)($_POST['jumlah'] ?? 0);

    if ($jumlah > 0 && $_SESSION['saldo'] >= $jumlah) {
        $_SESSION['saldo'] -= $jumlah;
        // ✅ Regenerate token setelah transaksi sukses (best practice)
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        $notifikasi = "
        <div class='notif notif-sukses'>
            ✅ Transfer berhasil! <strong>Rp " . number_format($jumlah, 0, ',', '.') . "</strong>
            ke rekening <strong>" . htmlspecialchars($tujuan) . "</strong>.
        </div>";
    } else {
        $notifikasi = "<div class='notif notif-error'>❌ Jumlah tidak valid atau saldo tidak cukup!</div>";
    }
}

// Reset saldo
if (isset($_GET['reset'])) {
    $_SESSION['saldo'] = 50000000;
    header("Location: bank_aman.php");
    exit;
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>✅ Bank Nasional — eBanking AMAN (Anti-CSRF)</title>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&family=Fira+Code:wght@400;500&display=swap" rel="stylesheet">
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Plus Jakarta Sans', sans-serif;
            background: #0a0f1e;
            background-image:
                radial-gradient(ellipse 60% 50% at 10% 0%, rgba(34,197,94,.1) 0%, transparent 60%),
                radial-gradient(ellipse 50% 40% at 90% 100%, rgba(59,91,219,.07) 0%, transparent 60%);
            min-height: 100vh;
            display: flex; align-items: center; justify-content: center;
            padding: 2rem 1rem;
        }
        .container { width: 100%; max-width: 480px; }

        .safe-badge {
            background: #22c55e; color: #fff;
            text-align: center; padding: .6rem 1rem;
            border-radius: 10px 10px 0 0;
            font-size: .78rem; font-weight: 700; letter-spacing: .5px;
        }

        .card {
            background: rgba(15, 20, 40, 0.97);
            border: 1.5px solid rgba(34,197,94,.2);
            border-top: none;
            border-radius: 0 0 16px 16px;
            padding: 2rem;
            box-shadow: 0 24px 48px rgba(0,0,0,.6);
        }

        .bank-header {
            display: flex; align-items: center; gap: .75rem;
            margin-bottom: 1.5rem; padding-bottom: 1.25rem;
            border-bottom: 1px solid rgba(255,255,255,.07);
        }
        .bank-logo {
            width: 44px; height: 44px; background: #2563eb;
            border-radius: 10px; display: flex; align-items: center;
            justify-content: center; font-size: 1.3rem;
        }
        .bank-name { font-size: .72rem; color: #64748b; }
        .bank-title { font-size: 1rem; font-weight: 700; color: #f1f5f9; }

        .saldo-box {
            background: rgba(37,99,235,.1);
            border: 1px solid rgba(37,99,235,.2);
            border-radius: 10px; padding: 1rem 1.25rem; margin-bottom: 1.5rem;
        }
        .saldo-label { font-size: .72rem; color: #64748b; font-weight: 600; margin-bottom: .3rem; }
        .saldo-nilai { font-size: 1.6rem; font-weight: 700; color: #60a5fa; }
        .saldo-user { font-size: .8rem; color: #94a3b8; margin-top: .25rem; }

        .notif { padding: .85rem 1rem; border-radius: 8px; margin-bottom: 1.25rem; font-size: .88rem; font-weight: 500; }
        .notif-sukses { background: rgba(34,197,94,.1); border-left: 3px solid #22c55e; color: #4ade80; }
        .notif-error  { background: rgba(239,68,68,.1); border-left: 3px solid #ef4444; color: #fca5a5; }

        .form-title { font-size: .95rem; font-weight: 700; color: #f1f5f9; margin-bottom: 1.1rem; }

        .fg { margin-bottom: 1rem; }
        label { display: block; font-size: .75rem; font-weight: 600; color: #64748b; margin-bottom: .4rem; }
        input[type=text], input[type=number] {
            width: 100%; padding: .75rem .9rem;
            background: rgba(6,10,20,.8);
            border: 1.5px solid rgba(255,255,255,.08);
            border-radius: 8px; font-size: .9rem;
            font-family: inherit; outline: none; color: #f1f5f9;
        }
        input:focus { border-color: #22c55e; box-shadow: 0 0 0 3px rgba(34,197,94,.15); }

        .btn-transfer {
            width: 100%; padding: .85rem;
            background: #22c55e; color: #fff;
            border: none; border-radius: 8px; font-size: .92rem;
            font-weight: 700; cursor: pointer; font-family: inherit;
            box-shadow: 0 4px 14px rgba(34,197,94,.4);
            transition: all .15s ease;
        }
        .btn-transfer:hover { background: #16a34a; transform: translateY(-1px); }

        .reset-link {
            display: block; text-align: center; margin-top: 1rem;
            font-size: .78rem; color: #475569; text-decoration: none;
        }
        .reset-link:hover { color: #94a3b8; }

        /* Token info box */
        .token-box {
            margin-top: 1.5rem;
            background: rgba(34,197,94,.06);
            border: 1px dashed rgba(34,197,94,.25);
            border-radius: 8px; padding: .85rem 1rem;
        }
        .token-box p { font-size: .72rem; color: #4ade80; font-weight: 700; margin-bottom: .5rem; }
        .token-val {
            font-family: 'Fira Code', monospace; font-size: .7rem;
            color: #94a3b8; word-break: break-all; line-height: 1.6;
        }
        .token-val strong { color: #4ade80; }
    </style>
</head>
<body>
<div class="container">
    <div class="safe-badge">✅ VERSI AMAN (PATCHED) — Anti-CSRF Token Aktif</div>
    <div class="card">

        <div class="bank-header">
            <div class="bank-logo">🏦</div>
            <div>
                <div class="bank-name">BANK NASIONAL INDONESIA</div>
                <div class="bank-title">Internet Banking — Secured</div>
            </div>
        </div>

        <div class="saldo-box">
            <div class="saldo-label">SALDO REKENING</div>
            <div class="saldo-nilai">Rp <?php echo number_format($_SESSION['saldo'], 0, ',', '.'); ?></div>
            <div class="saldo-user">👤 <?php echo htmlspecialchars($_SESSION['user']); ?></div>
        </div>

        <?php echo $notifikasi; ?>

        <div class="form-title">💸 Form Transfer Dana</div>

        <!-- ✅ FORM AMAN: Ada csrf_token tersembunyi! -->
        <form method="POST" action="bank_aman.php">

            <!-- ✅ PATCH 3: Input hidden berisi CSRF Token -->
            <input type="hidden" name="csrf_token"
                   value="<?php echo $_SESSION['csrf_token']; ?>">

            <div class="fg">
                <label>No. Rekening Tujuan</label>
                <input type="text" name="rekening_tujuan" placeholder="Contoh: 1234-5678-9012" required>
            </div>
            <div class="fg">
                <label>Jumlah Transfer (Rp)</label>
                <input type="number" name="jumlah" placeholder="Contoh: 1000000" min="1" required>
            </div>
            <button type="submit" class="btn-transfer">💸 KIRIM DANA SEKARANG</button>
        </form>

        <a href="?reset=1" class="reset-link" onclick="return confirm('Reset saldo ke Rp 50.000.000?')">🔄 Reset Saldo</a>

        <!-- Tampilkan token untuk keperluan View Source praktikum -->
        <div class="token-box">
            <p>🛡️ CSRF TOKEN AKTIF (lihat di View Page Source):</p>
            <div class="token-val">
                name="csrf_token"<br>
                value="<strong><?php echo $_SESSION['csrf_token']; ?></strong>"
            </div>
        </div>
    </div>
</div>
</body>
</html>