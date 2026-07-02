<?php
// ============================================================
// FILE: buku_tamu_rentan.php
// TUJUAN: Demonstrasi Stored XSS — VERSI RENTAN (VULNERABLE)
// PERINGATAN: File ini SENGAJA dibuat rentan untuk praktikum!
// ============================================================

$file_data = "komentar_rentan.txt";

// Fitur reset: hapus semua komentar (berguna kalau web rusak kena XSS)
if (isset($_GET['reset'])) {
    file_put_contents($file_data, "");
    header("Location: buku_tamu_rentan.php");
    exit;
}

// Simpan komentar baru ke file .txt
if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $nama  = $_POST['nama']  ?? 'Anonim';
    $pesan = $_POST['pesan'] ?? '';
    if (!empty($pesan)) {
        // Format: Nama|Pesan (dipisah | dan newline)
        $data_baru = $nama . "|" . $pesan . "\n";
        file_put_contents($file_data, $data_baru, FILE_APPEND);
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>⚠️ Buku Tamu Rentan XSS</title>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Plus Jakarta Sans', sans-serif;
            background: #0a0f1e;
            background-image:
                radial-gradient(ellipse 60% 50% at 10% 0%, rgba(239,68,68,.12) 0%, transparent 60%),
                radial-gradient(ellipse 50% 40% at 90% 100%, rgba(239,68,68,.07) 0%, transparent 60%);
            min-height: 100vh;
            padding: 2rem 1rem;
        }
        .container { max-width: 620px; margin: 0 auto; }

        .warning-banner {
            background: #ef4444; color: #fff;
            border-radius: 10px 10px 0 0;
            padding: .75rem 1.25rem;
            font-size: .82rem; font-weight: 600;
            text-align: center;
        }

        .card {
            background: rgba(15, 20, 40, 0.95);
            border: 1.5px solid rgba(239,68,68,.25);
            border-top: none;
            border-radius: 0 0 14px 14px;
            padding: 1.75rem;
            margin-bottom: 1.5rem;
            box-shadow: 0 24px 48px rgba(0,0,0,.5);
        }

        .card-title { font-size: 1.25rem; font-weight: 700; color: #f1f5f9; margin-bottom: .25rem; }
        .card-sub { font-size: .82rem; color: #64748b; margin-bottom: 1.5rem; }

        .payload-hint {
            background: rgba(249,115,22,.1); border: 1.5px dashed rgba(249,115,22,.4);
            border-radius: 8px; padding: .75rem 1rem;
            font-size: .82rem; color: #fb923c; margin-bottom: 1.25rem;
            line-height: 1.6;
        }
        .payload-hint code {
            font-family: monospace;
            background: rgba(249,115,22,.15); padding: .1rem .4rem; border-radius: 4px;
            font-size: .82rem; color: #fb923c; word-break: break-all;
        }

        .fg { margin-bottom: 1rem; }
        label { display: block; font-size: .78rem; font-weight: 600; color: #64748b; margin-bottom: .35rem; }
        input[type=text], textarea {
            width: 100%; padding: .7rem .9rem;
            background: rgba(6,10,20,.7);
            border: 1.5px solid rgba(255,255,255,.08); border-radius: 8px;
            font-size: .88rem; font-family: inherit; outline: none;
            color: #f1f5f9;
        }
        input:focus, textarea:focus {
            border-color: #ef4444;
            box-shadow: 0 0 0 3px rgba(239,68,68,.15);
            background: rgba(6,10,20,.9);
        }
        textarea { resize: vertical; min-height: 90px; }

        .btn-row { display: flex; align-items: center; gap: 1rem; }
        .btn-submit {
            padding: .7rem 1.5rem; background: #ef4444; color: #fff;
            border: none; border-radius: 8px; font-size: .9rem;
            font-weight: 600; cursor: pointer; font-family: inherit;
            box-shadow: 0 4px 14px rgba(239,68,68,.4);
        }
        .btn-submit:hover { background: #dc2626; transform: translateY(-1px); }
        .btn-reset {
            font-size: .78rem; color: #ef4444; text-decoration: none; font-weight: 600;
        }
        .btn-reset:hover { text-decoration: underline; }

        hr { border: none; border-top: 1.5px dashed rgba(255,255,255,.07); margin: 1.5rem 0; }

        .section-title { font-size: 1rem; font-weight: 700; color: #f1f5f9; margin-bottom: 1rem; }

        .komentar {
            background: rgba(192,38,211,.08); padding: .85rem 1rem;
            margin-bottom: .75rem; border-left: 4px solid #c026d3;
            border-radius: 0 8px 8px 0; font-size: .88rem; color: #e2e8f0;
        }
        .komentar b { color: #d946ef; }

        .empty-msg { font-size: .85rem; color: #475569; font-style: italic; }

        .link-aman {
            text-align: center; margin-top: 1rem;
            font-size: .82rem; color: #475569;
        }
        .link-aman a { color: #22c55e; font-weight: 600; text-decoration: none; }
        .link-aman a:hover { text-decoration: underline; }
    </style>
</head>
<body>
<div class="container">

    <div class="warning-banner">⚠️ VERSI RENTAN (VULNERABLE) — Stored XSS Demo</div>

    <div class="card">
        <div class="card-title">📖 Buku Tamu Pengunjung</div>
        <div class="card-sub">Praktikum P10 — Simulasi Serangan Stored XSS</div>

        <div class="payload-hint">
            <strong>🎯 Coba Payload Serangan di kolom Pesan:</strong><br>
            <code>&lt;script&gt;alert('Anda Kena Hack!');&lt;/script&gt;</code><br><br>
            Setelah kirim → <strong>tekan F5 (Refresh)</strong> → popup akan terus muncul!<br>
            Ini karena script tersimpan permanen di file <code>komentar_rentan.txt</code>
        </div>

        <form method="POST" action="">
            <div class="fg">
                <label>Nama Anda</label>
                <input type="text" name="nama" placeholder="Contoh: Budi Santoso" required>
            </div>
            <div class="fg">
                <label>Pesan / Komentar</label>
                <textarea name="pesan" placeholder="Tulis pesan... atau payload XSS!" required></textarea>
            </div>
            <div class="btn-row">
                <button type="submit" class="btn-submit">📨 Kirim Pesan</button>
                <a href="?reset=1" class="btn-reset" onclick="return confirm('Hapus semua komentar?')">🗑️ Hapus Semua Komentar</a>
            </div>
        </form>

        <hr>
        <div class="section-title">💬 Daftar Komentar:</div>

        <?php
        if (file_exists($file_data)) {
            $isi_file = file($file_data, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            if (count($isi_file) > 0) {
                foreach ($isi_file as $baris) {
                    $parts = explode("|", $baris, 2);
                    $nama_user  = $parts[0] ?? 'Anonim';
                    $pesan_user = $parts[1] ?? '';
                    // ⚠️ KODE RENTAN: langsung echo tanpa sanitasi
                    echo "<div class='komentar'><b>$nama_user:</b> $pesan_user</div>";
                }
            } else {
                echo "<p class='empty-msg'>Belum ada komentar. Jadilah yang pertama!</p>";
            }
        } else {
            echo "<p class='empty-msg'>Belum ada komentar. Jadilah yang pertama!</p>";
        }
        ?>

        <p class="link-aman">Lihat versi aman → <a href="buku_tamu_aman.php">buku_tamu_aman.php</a></p>
    </div>
</div>
</body>
</html>