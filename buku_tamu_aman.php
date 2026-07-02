<?php
// ============================================================
// FILE: buku_tamu_aman.php
// TUJUAN: Versi AMAN menggunakan htmlspecialchars() (PATCHED)
// Celah Stored XSS sudah ditutup dengan HTML Escaping
// ============================================================

$file_data = "komentar_aman.txt";

// Fitur reset komentar
if (isset($_GET['reset'])) {
    file_put_contents($file_data, "");
    header("Location: buku_tamu_aman.php");
    exit;
}

// Simpan komentar baru ke file .txt
if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $nama  = $_POST['nama']  ?? 'Anonim';
    $pesan = $_POST['pesan'] ?? '';
    if (!empty($pesan)) {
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
    <title>✅ Buku Tamu Aman — Anti XSS</title>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Plus Jakarta Sans', sans-serif;
            background: #0a0f1e;
            background-image:
                radial-gradient(ellipse 60% 50% at 10% 0%, rgba(34,197,94,.1) 0%, transparent 60%),
                radial-gradient(ellipse 50% 40% at 90% 100%, rgba(34,197,94,.06) 0%, transparent 60%);
            min-height: 100vh;
            padding: 2rem 1rem;
        }
        .container { max-width: 620px; margin: 0 auto; }

        .safe-banner {
            background: #22c55e; color: #fff;
            border-radius: 10px 10px 0 0;
            padding: .75rem 1.25rem;
            font-size: .82rem; font-weight: 600;
            text-align: center;
        }

        .card {
            background: rgba(15, 20, 40, 0.95);
            border: 1.5px solid rgba(34,197,94,.25);
            border-top: none;
            border-radius: 0 0 14px 14px;
            padding: 1.75rem;
            margin-bottom: 1.5rem;
            box-shadow: 0 24px 48px rgba(0,0,0,.5);
        }

        .card-title { font-size: 1.25rem; font-weight: 700; color: #f1f5f9; margin-bottom: .25rem; }
        .card-sub { font-size: .82rem; color: #64748b; margin-bottom: 1.5rem; }

        .patch-info {
            background: rgba(34,197,94,.08); border: 1.5px dashed rgba(34,197,94,.35);
            border-radius: 8px; padding: .75rem 1rem;
            font-size: .82rem; color: #4ade80; margin-bottom: 1.25rem;
            line-height: 1.6;
        }
        .patch-info code {
            font-family: monospace;
            background: rgba(34,197,94,.12); padding: .1rem .4rem; border-radius: 4px;
            font-size: .82rem; color: #4ade80; word-break: break-all;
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
            border-color: #22c55e;
            box-shadow: 0 0 0 3px rgba(34,197,94,.15);
            background: rgba(6,10,20,.9);
        }
        textarea { resize: vertical; min-height: 90px; }

        .btn-row { display: flex; align-items: center; gap: 1rem; }
        .btn-submit {
            padding: .7rem 1.5rem; background: #22c55e; color: #fff;
            border: none; border-radius: 8px; font-size: .9rem;
            font-weight: 600; cursor: pointer; font-family: inherit;
            box-shadow: 0 4px 14px rgba(34,197,94,.4);
        }
        .btn-submit:hover { background: #16a34a; transform: translateY(-1px); }
        .btn-reset {
            font-size: .78rem; color: #ef4444; text-decoration: none; font-weight: 600;
        }
        .btn-reset:hover { text-decoration: underline; }

        hr { border: none; border-top: 1.5px dashed rgba(255,255,255,.07); margin: 1.5rem 0; }

        .section-title { font-size: 1rem; font-weight: 700; color: #f1f5f9; margin-bottom: 1rem; }

        .komentar {
            background: rgba(34,197,94,.07); padding: .85rem 1rem;
            margin-bottom: .75rem; border-left: 4px solid #22c55e;
            border-radius: 0 8px 8px 0; font-size: .88rem; color: #e2e8f0;
        }
        .komentar b { color: #4ade80; }

        .empty-msg { font-size: .85rem; color: #475569; font-style: italic; }

        /* Penjelasan teknis */
        .how-it-works {
            margin-top: 1.5rem;
            background: #0f172a; border-radius: 10px; padding: 1.1rem;
        }
        .how-it-works p { color: #94a3b8; font-size: .72rem; font-weight: 600; margin-bottom: .7rem; }
        .how-it-works .code-line {
            font-family: monospace; font-size: .78rem;
            margin-bottom: .5rem; line-height: 1.6; display: block;
        }
        .code-bad  { color: #f87171; }
        .code-good { color: #4ade80; }
        .code-note { color: #94a3b8; font-size: .72rem; }

        .transform-box {
            margin-top: .8rem; background: #1e293b; border-radius: 8px; padding: .85rem;
        }
        .transform-box p { color: #64748b; font-size: .7rem; margin-bottom: .4rem; }
        .transform-row {
            display: flex; align-items: center; gap: .5rem;
            font-family: monospace; font-size: .75rem; margin-bottom: .3rem;
        }
        .arrow { color: #f59e0b; }
        .before { color: #f87171; }
        .after  { color: #4ade80; }

        .link-vuln {
            text-align: center; margin-top: 1rem;
            font-size: .82rem; color: #64748b;
        }
        .link-vuln a { color: #ef4444; font-weight: 600; text-decoration: none; }
        .link-vuln a:hover { text-decoration: underline; }
    </style>
</head>
<body>
<div class="container">

    <div class="safe-banner">✅ VERSI AMAN (PATCHED) — htmlspecialchars() Anti-XSS</div>

    <div class="card">
        <div class="card-title">📖 Buku Tamu Pengunjung</div>
        <div class="card-sub">Praktikum P10 — Mitigasi Stored XSS</div>

        <div class="patch-info">
            <strong>🛡️ Uji Serangan yang Sama:</strong><br>
            <code>&lt;script&gt;alert('Anda Kena Hack!');&lt;/script&gt;</code><br><br>
            Sekarang sistem akan <strong>mencetak teks apa adanya</strong> — bukan menjalankan script!<br>
            Cek <strong>View Page Source</strong> → lihat <code>&amp;lt;script&amp;gt;</code> bukan <code>&lt;script&gt;</code>
        </div>

        <form method="POST" action="">
            <div class="fg">
                <label>Nama Anda</label>
                <input type="text" name="nama" placeholder="Contoh: Budi Santoso" required>
            </div>
            <div class="fg">
                <label>Pesan / Komentar</label>
                <textarea name="pesan" placeholder="Coba masukkan payload XSS — tidak akan berhasil!" required></textarea>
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

                    // ✅ KODE AMAN: htmlspecialchars() mengubah karakter berbahaya
                    // < menjadi &lt;  |  > menjadi &gt;  |  " menjadi &quot;
                    // Hasilnya: <script> hanya tampil sebagai teks, TIDAK dieksekusi browser
                    $nama_aman  = htmlspecialchars($nama_user,  ENT_QUOTES, 'UTF-8');
                    $pesan_aman = htmlspecialchars($pesan_user, ENT_QUOTES, 'UTF-8');

                    echo "<div class='komentar'><b>$nama_aman:</b> $pesan_aman</div>";
                }
            } else {
                echo "<p class='empty-msg'>Belum ada komentar. Jadilah yang pertama!</p>";
            }
        } else {
            echo "<p class='empty-msg'>Belum ada komentar. Jadilah yang pertama!</p>";
        }
        ?>

        <!-- Penjelasan teknis cara kerja htmlspecialchars -->
        <div class="how-it-works">
            <p>✅ CARA KERJA HTMLSPECIALCHARS() — KENAPA XSS GAGAL:</p>

            <span class="code-line code-bad">// ❌ SEBELUM (Rentan):</span>
            <span class="code-line code-bad">echo "&lt;div&gt;$pesan_user&lt;/div&gt;";</span>
            <span class="code-line code-note">// Browser membaca &lt;script&gt; sebagai TAG HTML → langsung dieksekusi!</span>

            <br>
            <span class="code-line code-good">// ✅ SESUDAH (Aman):</span>
            <span class="code-line code-good">$pesan_aman = htmlspecialchars($pesan_user, ENT_QUOTES, 'UTF-8');</span>
            <span class="code-line code-good">echo "&lt;div&gt;$pesan_aman&lt;/div&gt;";</span>
            <span class="code-line code-note">// Browser membaca &amp;lt;script&amp;gt; sebagai TEKS BIASA → tidak dieksekusi!</span>

            <div class="transform-box">
                <p>TRANSFORMASI KARAKTER OLEH htmlspecialchars():</p>
                <div class="transform-row"><span class="before">&lt;</span><span class="arrow">→</span><span class="after">&amp;lt;</span></div>
                <div class="transform-row"><span class="before">&gt;</span><span class="arrow">→</span><span class="after">&amp;gt;</span></div>
                <div class="transform-row"><span class="before">"</span><span class="arrow">→</span><span class="after">&amp;quot;</span></div>
                <div class="transform-row"><span class="before">'</span><span class="arrow">→</span><span class="after">&amp;#039;</span></div>
                <div class="transform-row"><span class="before">&amp;</span><span class="arrow">→</span><span class="after">&amp;amp;</span></div>
            </div>
        </div>

        <p class="link-vuln">Lihat versi rentan → <a href="buku_tamu_rentan.php">buku_tamu_rentan.php</a></p>
    </div>
</div>
</body>
</html>