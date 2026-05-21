<?php
/**
 * UTS Kriptografi - Pembelajaran Berbasis Proyek (PjBL)
 * Nama    : Aditia Pratama
 * Deskripsi: Super App Kriptografi Terpadu (Single File Application)
 * Fitur   : Caesar Cipher, XOR Cipher, SHA-256, RSA OpenSSL, Digital Signature
 */

// ============================================================
// 0. EMBED openssl.cnf ke file sementara (tidak perlu file terpisah)
// ============================================================
function get_openssl_config() {
    // Coba cari file lokal dulu (jika ada di direktori yang sama)
    $localConfig = __DIR__ . '/openssl.cnf';
    if (file_exists($localConfig)) {
        return $localConfig;
    }

    // Embed minimal openssl.cnf langsung ke temp dir
    // Solusi agar bisa berjalan di shared hosting tanpa file openssl.cnf
    $tempConfig = sys_get_temp_dir() . '/uts_openssl_' . md5(__FILE__) . '.cnf';
    if (!file_exists($tempConfig)) {
        $cnfContent = <<<CNF
[ req ]
default_bits        = 2048
default_keyfile     = privkey.pem
distinguished_name  = req_distinguished_name
x509_extensions     = v3_ca
string_mask         = utf8only
prompt              = no

[ req_distinguished_name ]
countryName         = ID
organizationName    = UTS Kriptografi PjBL

[ v3_ca ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints    = critical, CA:true
keyUsage            = critical, digitalSignature, cRLSign, keyCertSign
CNF;
        file_put_contents($tempConfig, $cnfContent);
    }

    // Fallback path untuk Laragon / XAMPP Windows (jika di lokal)
    $windowsPaths = [
        'C:/laragon/bin/php/php-8.1.10-Win32-vs16-x64/extras/ssl/openssl.cnf',
        'C:/laragon/bin/php/php-8.1.12-Win32-vs16-x64/extras/ssl/openssl.cnf',
        'C:/xampp/php/extras/ssl/openssl.cnf',
    ];
    foreach ($windowsPaths as $path) {
        if (file_exists($path)) return $path;
    }

    return $tempConfig;
}

// ============================================================
// 1. FUNGSI-FUNGSI KRIPTOGRAFI
// ============================================================

// --- A. Caesar Cipher ---
// Prinsip: geser setiap huruf sebanyak $key posisi dalam alfabet (mod 26)
// Dekripsi = geser ke arah sebaliknya (negatif)
function caesar_cipher(string $text, int $key, bool $is_encrypt): string {
    $result = "";
    // Normalisasi kunci: pastikan selalu positif dalam rentang 0-25
    $shift = $key % 26;
    if (!$is_encrypt) {
        $shift = -$shift;
    }
    if ($shift < 0) $shift += 26;

    for ($i = 0; $i < strlen($text); $i++) {
        $char = $text[$i];
        if (ctype_upper($char)) {
            // Huruf kapital: geser dalam rentang ASCII A (65) - Z (90)
            $result .= chr((ord($char) - ord('A') + $shift) % 26 + ord('A'));
        } elseif (ctype_lower($char)) {
            // Huruf kecil: geser dalam rentang ASCII a (97) - z (122)
            $result .= chr((ord($char) - ord('a') + $shift) % 26 + ord('a'));
        } else {
            // Karakter lain (angka, spasi, simbol) tetap dipertahankan
            $result .= $char;
        }
    }
    return $result;
}

// --- B. XOR Cipher ---
// Prinsip: setiap byte pesan di-XOR dengan byte kunci (berulang jika kunci lebih pendek)
// Sifat involusi: A XOR B = C, maka C XOR B = A (kunci enkripsi = kunci dekripsi)
function xor_cipher(string $text, string $key): string {
    $output  = '';
    $keyLen  = strlen($key);
    if ($keyLen === 0) return $text;
    for ($i = 0; $i < strlen($text); $i++) {
        $output .= $text[$i] ^ $key[$i % $keyLen];
    }
    return $output;
}

// --- C. SHA-256 Hashing ---
// Fungsi hash satu arah (one-way), tidak bisa didekripsi
// Efek Avalanche: ubah 1 karakter => hash berubah total
function sha256_hash(string $text, string $salt = '', bool $use_hmac = false): string {
    if ($use_hmac && $salt !== '') {
        // HMAC-SHA256: lebih aman, kunci rahasia dipadukan secara kriptografis
        return hash_hmac('sha256', $text, $salt);
    }
    if ($salt !== '') {
        // Salted hash biasa: salt digabung sebelum di-hash
        return hash('sha256', $text . $salt);
    }
    // Hash biasa tanpa salt
    return hash('sha256', $text);
}

// --- D. RSA: Generate Keypair ---
// RSA = asimetris: Public Key untuk enkripsi, Private Key untuk dekripsi
function generate_rsa_keys(int $key_bits = 2048): array {
    $configPath = get_openssl_config();
    $config = [
        "digest_alg"        => "sha256",
        "private_key_bits"  => $key_bits,
        "private_key_type"  => OPENSSL_KEYTYPE_RSA,
        "config"            => $configPath,
    ];

    $res = openssl_pkey_new($config);
    if (!$res) {
        $err = '';
        while ($msg = openssl_error_string()) $err .= $msg . ' ';
        return ['error' => 'Gagal generate RSA Keypair: ' . ($err ?: 'OpenSSL tidak tersedia di server ini.')];
    }

    openssl_pkey_export($res, $private_key, null, $config);
    $key_details = openssl_pkey_get_details($res);
    $public_key  = $key_details['key'];

    return ['public' => $public_key, 'private' => $private_key];
}

// --- D. RSA: Enkripsi (pakai Public Key) ---
function rsa_encrypt(string $text, string $public_key_pem): array {
    $pubkey = openssl_pkey_get_public($public_key_pem);
    if (!$pubkey) {
        return ['error' => 'Public Key tidak valid! Pastikan format PEM benar (mulai dari -----BEGIN PUBLIC KEY-----)'];
    }
    $encrypted = '';
    if (!openssl_public_encrypt($text, $encrypted, $pubkey)) {
        return ['error' => 'Gagal enkripsi RSA. Pesan mungkin terlalu panjang untuk ukuran kunci ini. ' . openssl_error_string()];
    }
    // Output dalam format Base64 agar mudah dibaca & disalin
    return ['success' => base64_encode($encrypted)];
}

// --- D. RSA: Dekripsi (pakai Private Key) ---
function rsa_decrypt(string $ciphertext_b64, string $private_key_pem): array {
    $privkey = openssl_pkey_get_private($private_key_pem);
    if (!$privkey) {
        return ['error' => 'Private Key tidak valid! Pastikan format PEM benar (mulai dari -----BEGIN RSA PRIVATE KEY-----)'];
    }
    $ciphertext = base64_decode($ciphertext_b64, true);
    if ($ciphertext === false || strlen($ciphertext) === 0) {
        return ['error' => 'Format Ciphertext bukan Base64 yang valid!'];
    }
    $decrypted = '';
    if (!openssl_private_decrypt($ciphertext, $decrypted, $privkey)) {
        return ['error' => 'Gagal dekripsi RSA. Pastikan Private Key cocok dengan Public Key yang digunakan saat enkripsi.'];
    }
    return ['success' => $decrypted];
}

// --- E. Digital Signature: Sign Dokumen (pakai Private Key) ---
// Tanda tangan = hash dokumen yang dienkripsi dengan Private Key
function sign_document(string $data, string $private_key_pem): array {
    $privkey = openssl_pkey_get_private($private_key_pem);
    if (!$privkey) {
        return ['error' => 'Private Key tidak valid!'];
    }
    $signature = '';
    if (!openssl_sign($data, $signature, $privkey, OPENSSL_ALGO_SHA256)) {
        return ['error' => 'Gagal menandatangani dokumen: ' . openssl_error_string()];
    }
    return ['success' => base64_encode($signature)];
}

// --- E. Digital Signature: Verifikasi (pakai Public Key) ---
// Verifikasi = bandingkan hash dokumen dengan signature yang di-dekripsi Public Key
function verify_document(string $data, string $signature_b64, string $public_key_pem): array {
    $pubkey = openssl_pkey_get_public($public_key_pem);
    if (!$pubkey) {
        return ['error' => 'Public Key tidak valid!'];
    }
    $signature = base64_decode($signature_b64, true);
    if ($signature === false || strlen($signature) === 0) {
        return ['error' => 'Format Signature bukan Base64 yang valid!'];
    }
    $status = openssl_verify($data, $signature, $pubkey, OPENSSL_ALGO_SHA256);
    if ($status === 1) {
        return ['success' => '✅ DOKUMEN SAH! Tanda tangan valid — isi dokumen tidak dimodifikasi (Anti-Tampering terbukti).'];
    } elseif ($status === 0) {
        return ['warning' => '❌ TANDA TANGAN TIDAK VALID! Dokumen telah dimodifikasi (Tampered) atau Public Key salah.'];
    }
    return ['error' => 'Terjadi kesalahan verifikasi: ' . openssl_error_string()];
}

// ============================================================
// 2. ROUTING — switch-case berdasarkan ?tool= di URL
// ============================================================
$tool = $_GET['tool'] ?? 'caesar';
$allowed_tools = ['caesar', 'xor', 'sha256', 'rsa', 'signature'];
if (!in_array($tool, $allowed_tools, true)) {
    $tool = 'caesar';
}

// Inisialisasi variabel output & input
$output      = null;
$error       = null;
$warning     = null;
$success_msg = null;
$message     = '';
$key         = '';
$action      = 'encrypt';
$salt        = '';
$use_hmac    = false;
$key_bits    = '2048';
$public_key  = '';
$private_key = '';
$signature   = '';
$rsa_action  = 'encrypt';
$sig_action  = 'sign';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    switch ($tool) {

        // ---- CAESAR ----
        case 'caesar':
            $message = trim($_POST['message'] ?? '');
            $key     = $_POST['key'] ?? '3';
            $action  = $_POST['action'] ?? 'encrypt';
            if ($message === '') {
                $error = 'Pesan tidak boleh kosong.';
            } elseif (!is_numeric($key) || (int)$key < 1 || (int)$key > 25) {
                $error = 'Kunci harus berupa angka antara 1 sampai 25.';
            } else {
                $output = caesar_cipher($message, (int)$key, $action === 'encrypt');
            }
            break;

        // ---- XOR ----
        case 'xor':
            $message = trim($_POST['message'] ?? '');
            $key     = $_POST['key'] ?? '';
            $action  = $_POST['action'] ?? 'encrypt';
            if ($message === '' || $key === '') {
                $error = 'Pesan dan Kunci wajib diisi.';
            } else {
                if ($action === 'encrypt') {
                    // Enkripsi: plaintext -> XOR -> tampilkan dalam HEX
                    $output = bin2hex(xor_cipher($message, $key));
                } else {
                    // Dekripsi: validasi bahwa input adalah HEX valid
                    // Hapus spasi & newline yang mungkin tersisip saat copy-paste
                    $clean_hex = preg_replace('/\s+/', '', $message);
                    if (!ctype_xdigit($clean_hex) || strlen($clean_hex) % 2 !== 0) {
                        $error = 'Input untuk dekripsi harus berupa teks Hexadecimal yang valid (contoh: 4b756e6369).';
                    } else {
                        $output = xor_cipher(hex2bin($clean_hex), $key);
                    }
                }
            }
            break;

        // ---- SHA-256 ----
        case 'sha256':
            $message  = trim($_POST['message'] ?? '');
            $salt     = $_POST['salt'] ?? '';
            $use_hmac = isset($_POST['use_hmac']);
            if ($message === '') {
                $error = 'Data yang akan di-hash tidak boleh kosong.';
            } else {
                $output = sha256_hash($message, $salt, $use_hmac);
            }
            break;

        // ---- RSA ----
        case 'rsa':
            $rsa_action  = $_POST['rsa_action'] ?? 'generate';
            $key_bits    = $_POST['key_bits'] ?? '2048';
            $public_key  = trim($_POST['public_key'] ?? '');
            $private_key = trim($_POST['private_key'] ?? '');
            $message     = trim($_POST['message'] ?? '');

            if ($rsa_action === 'generate') {
                $res = generate_rsa_keys((int)$key_bits);
                if (isset($res['error'])) {
                    $error = $res['error'];
                } else {
                    $public_key  = $res['public'];
                    $private_key = $res['private'];
                    $success_msg = "✅ Keypair RSA {$key_bits}-bit berhasil di-generate! Salin dan simpan kedua kunci ini.";
                }
            } elseif ($rsa_action === 'encrypt') {
                if ($message === '' || $public_key === '') {
                    $error = 'Pesan dan Public Key wajib diisi.';
                } else {
                    $res = rsa_encrypt($message, $public_key);
                    isset($res['error']) ? $error = $res['error'] : $output = $res['success'];
                }
            } elseif ($rsa_action === 'decrypt') {
                if ($message === '' || $private_key === '') {
                    $error = 'Ciphertext (Base64) dan Private Key wajib diisi.';
                } else {
                    $res = rsa_decrypt($message, $private_key);
                    isset($res['error']) ? $error = $res['error'] : $output = $res['success'];
                }
            }
            break;

        // ---- DIGITAL SIGNATURE ----
        case 'signature':
            $sig_action  = $_POST['sig_action'] ?? 'sign';
            $message     = trim($_POST['message'] ?? '');
            $signature   = trim($_POST['signature'] ?? '');
            $public_key  = trim($_POST['public_key'] ?? '');
            $private_key = trim($_POST['private_key'] ?? '');

            if ($sig_action === 'generate') {
                $res = generate_rsa_keys(2048);
                if (isset($res['error'])) {
                    $error = $res['error'];
                } else {
                    $public_key  = $res['public'];
                    $private_key = $res['private'];
                    $success_msg = '✅ Keypair RSA berhasil di-generate untuk Digital Signature!';
                }
            } elseif ($sig_action === 'sign') {
                if ($message === '' || $private_key === '') {
                    $error = 'Isi Dokumen dan Private Key wajib diisi.';
                } else {
                    $res = sign_document($message, $private_key);
                    isset($res['error']) ? $error = $res['error'] : $output = $res['success'];
                }
            } elseif ($sig_action === 'verify') {
                if ($message === '' || $signature === '' || $public_key === '') {
                    $error = 'Semua field (Dokumen, Signature, dan Public Key) wajib diisi.';
                } else {
                    $res = verify_document($message, $signature, $public_key);
                    if (isset($res['error']))        $error       = $res['error'];
                    elseif (isset($res['warning']))  $warning     = $res['warning'];
                    else                             $success_msg = $res['success'];
                }
            }
            break;
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CryptoToolkit — Super App Kriptografi</title>
    <meta name="description" content="Aplikasi Web Kriptografi Terpadu: Caesar, XOR, SHA-256, RSA, Digital Signature">
    <meta name="author" content="Aditia Pratama">
    <link href="https://fonts.googleapis.com/css2?family=Syne:wght@400;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg:          #080c14;
            --sidebar:     #0d1220;
            --card:        rgba(13, 18, 32, 0.8);
            --border:      rgba(255,255,255,0.07);
            --border-hi:   rgba(99,102,241,0.4);
            --primary:     #6366f1;
            --primary-d:   #4f46e5;
            --primary-glow:rgba(99,102,241,0.15);
            --emerald:     #10b981;
            --emerald-d:   #059669;
            --text:        #f1f5f9;
            --muted:       #8892a4;
            --dark:        #3d4a5c;
            --error:       #ef4444;
            --warn:        #f59e0b;
            --radius:      16px;
            --radius-sm:   10px;
            --ease:        cubic-bezier(.4,0,.2,1);
        }

        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            font-family: 'Syne', sans-serif;
            background: var(--bg);
            color: var(--text);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            background-image:
                radial-gradient(ellipse 60% 40% at 10% 0%, rgba(99,102,241,.10) 0%, transparent 60%),
                radial-gradient(ellipse 50% 40% at 90% 100%, rgba(16,185,129,.07) 0%, transparent 60%);
        }

        /* ========= LAYOUT ========= */
        .wrap { display: grid; grid-template-columns: 270px 1fr; min-height: 100vh; }

        /* ========= SIDEBAR ========= */
        aside {
            background: var(--sidebar);
            border-right: 1px solid var(--border);
            padding: 2rem 1.25rem;
            display: flex; flex-direction: column; justify-content: space-between;
            position: sticky; top: 0; height: 100vh; overflow-y: auto;
        }

        .brand { margin-bottom: 2rem; }
        .brand-name {
            font-size: 1.45rem; font-weight: 800; letter-spacing: -.5px;
            background: linear-gradient(135deg, #a5b4fc, #6366f1 50%, #34d399);
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
            display: flex; align-items: center; gap: .5rem;
        }
        .brand-sub {
            font-size: .72rem; color: var(--muted); margin-top: .3rem;
            text-transform: uppercase; letter-spacing: 1.8px;
        }

        .nav { display: flex; flex-direction: column; gap: .3rem; flex-grow: 1; }

        .nav-item {
            display: flex; align-items: center; gap: .8rem;
            padding: .75rem 1rem; color: var(--muted);
            text-decoration: none; border-radius: var(--radius-sm);
            font-weight: 600; font-size: .9rem;
            transition: all .25s var(--ease);
            border: 1px solid transparent;
        }
        .nav-item:hover { color: var(--text); background: rgba(255,255,255,.03); }
        .nav-item.active {
            color: #fff;
            background: linear-gradient(135deg, rgba(99,102,241,.18), rgba(99,102,241,.06));
            border-color: rgba(99,102,241,.3);
            box-shadow: 0 4px 18px rgba(99,102,241,.12);
        }
        .nav-item.active .ni { color: var(--primary); }

        .nav-badge {
            margin-left: auto; font-size: .65rem; background: var(--warn);
            color: #000; padding: .15rem .45rem; border-radius: 99px; font-weight: 700;
        }

        .sidebar-footer {
            border-top: 1px solid var(--border); padding-top: 1.2rem; margin-top: 1.5rem;
            font-size: .78rem; color: var(--muted); line-height: 1.5;
        }
        .sidebar-footer strong { color: var(--text); }

        /* ========= MAIN ========= */
        main { padding: 2.5rem; display: flex; flex-direction: column; animation: fadeUp .4s var(--ease); }
        @keyframes fadeUp { from { opacity:0; transform:translateY(12px); } to { opacity:1; transform:translateY(0); } }

        .page-hd { margin-bottom: 1.75rem; }
        .page-title { font-size: 1.75rem; font-weight: 800; color: #fff; letter-spacing: -.5px; }
        .page-desc { font-size: .88rem; color: var(--muted); margin-top: .4rem; line-height: 1.55; }

        /* ========= INFO BADGE ========= */
        .info-bar {
            background: rgba(99,102,241,.08); border: 1px solid rgba(99,102,241,.2);
            border-radius: var(--radius-sm); padding: .75rem 1rem;
            font-size: .82rem; color: #a5b4fc; margin-bottom: 1.5rem;
            display: flex; gap: .5rem; align-items: flex-start; line-height: 1.5;
        }
        .info-bar svg { flex-shrink: 0; margin-top: .05rem; }

        /* ========= CARD ========= */
        .card {
            background: var(--card);
            backdrop-filter: blur(20px);
            border: 1px solid var(--border);
            border-radius: 20px;
            padding: 2.25rem;
            box-shadow: 0 24px 48px rgba(0,0,0,.35);
            margin-bottom: 1.5rem;
        }
        .card:hover { border-color: rgba(255,255,255,.1); }

        /* ========= FORM ========= */
        .fg { margin-bottom: 1.4rem; }
        .fg-row { display: grid; grid-template-columns: 1fr 1fr; gap: 1.25rem; }
        .fg-check { display: flex; align-items: center; gap: .6rem; padding-top: 1.7rem; }
        .fg-check input[type=checkbox] { width: 18px; height: 18px; cursor: pointer; accent-color: var(--primary); }

        label {
            display: block; font-size: .78rem; font-weight: 700;
            color: var(--muted); margin-bottom: .45rem;
            text-transform: uppercase; letter-spacing: .8px;
        }
        .fg-check label { margin-bottom: 0; text-transform: none; font-size: .88rem; cursor: pointer; letter-spacing: 0; }

        input[type=text], input[type=number], select, textarea {
            width: 100%;
            background: rgba(6,10,20,.7);
            border: 1px solid var(--border);
            border-radius: var(--radius-sm);
            padding: .85rem 1rem;
            color: var(--text);
            font-size: .92rem;
            font-family: inherit;
            transition: border-color .2s, box-shadow .2s;
            outline: none;
        }
        textarea { resize: vertical; min-height: 110px; }
        input:focus, select:focus, textarea:focus {
            border-color: var(--primary);
            box-shadow: 0 0 0 3px var(--primary-glow);
            background: rgba(6,10,20,.9);
        }
        .mono { font-family: 'JetBrains Mono', monospace; font-size: .82rem; }

        /* ========= BUTTONS ========= */
        .btn {
            display: inline-flex; align-items: center; justify-content: center; gap: .5rem;
            padding: .85rem 1.6rem; font-size: .92rem; font-weight: 700;
            border-radius: var(--radius-sm); cursor: pointer;
            transition: all .25s var(--ease); font-family: inherit; border: none; width: 100%;
        }
        .btn-primary {
            background: linear-gradient(135deg, var(--primary), var(--primary-d));
            color: #fff; box-shadow: 0 4px 16px rgba(99,102,241,.4);
        }
        .btn-primary:hover { transform: translateY(-2px); box-shadow: 0 8px 24px rgba(99,102,241,.55); filter: brightness(1.08); }
        .btn-green {
            background: linear-gradient(135deg, var(--emerald), var(--emerald-d));
            color: #fff; box-shadow: 0 4px 16px rgba(16,185,129,.4);
        }
        .btn-green:hover { transform: translateY(-2px); box-shadow: 0 8px 24px rgba(16,185,129,.55); }
        .btn-ghost {
            background: rgba(255,255,255,.05); border: 1px solid var(--border); color: var(--text);
        }
        .btn-ghost:hover { background: rgba(255,255,255,.09); border-color: rgba(255,255,255,.18); transform: translateY(-1px); }
        .btn:active { transform: translateY(0) !important; }

        /* ========= SUB-NAV ========= */
        .sub-nav {
            display: flex; gap: .4rem;
            background: rgba(6,10,20,.6); padding: .35rem;
            border-radius: 12px; border: 1px solid var(--border); margin-bottom: 1.75rem;
        }
        .snb {
            flex: 1; background: transparent; border: none; color: var(--muted);
            padding: .55rem .8rem; border-radius: 8px;
            font-weight: 700; font-size: .78rem; cursor: pointer;
            transition: all .2s var(--ease); text-transform: uppercase; letter-spacing: .5px;
            font-family: inherit;
        }
        .snb.active { background: var(--primary); color: #fff; box-shadow: 0 4px 12px rgba(99,102,241,.35); }
        .snb:hover:not(.active) { color: var(--text); background: rgba(255,255,255,.05); }

        /* ========= ALERTS ========= */
        .alert {
            padding: .9rem 1.1rem; border-radius: var(--radius-sm); margin-bottom: 1.4rem;
            display: flex; align-items: flex-start; gap: .7rem; font-size: .9rem; font-weight: 600;
            border: 1px solid transparent; animation: fadeUp .3s var(--ease); line-height: 1.45;
        }
        .alert svg { flex-shrink: 0; margin-top: .05rem; }
        .alert-error   { background: rgba(239,68,68,.09);  border-color: rgba(239,68,68,.22);  color: #fca5a5; }
        .alert-success { background: rgba(16,185,129,.09); border-color: rgba(16,185,129,.22); color: #6ee7b7; }
        .alert-warning { background: rgba(245,158,11,.09); border-color: rgba(245,158,11,.22); color: #fde68a; }

        /* ========= RESULT BOX ========= */
        .result-wrap { margin-top: 1.75rem; animation: fadeUp .35s var(--ease); }
        .result-label {
            font-size: .78rem; font-weight: 700; color: var(--muted); margin-bottom: .5rem;
            text-transform: uppercase; letter-spacing: .8px; display: flex; justify-content: space-between; align-items: center;
        }
        .result-box {
            background: rgba(4,8,16,.85); border: 1px solid var(--border-hi);
            border-radius: var(--radius-sm); padding: 1.25rem 3rem 1.25rem 1.25rem;
            position: relative;
        }
        .result-text {
            font-family: 'JetBrains Mono', monospace; font-size: .88rem;
            color: #34d399; word-break: break-all; white-space: pre-wrap; line-height: 1.65;
        }
        .btn-copy {
            position: absolute; top: .8rem; right: .8rem;
            background: rgba(255,255,255,.05); border: 1px solid var(--border);
            color: var(--muted); border-radius: 7px;
            width: 34px; height: 34px; display: flex; align-items: center; justify-content: center;
            cursor: pointer; transition: all .2s var(--ease);
        }
        .btn-copy:hover { background: rgba(99,102,241,.15); color: var(--primary); border-color: var(--primary); }
        .copy-tip {
            position: absolute; top: .8rem; right: 3.2rem;
            background: var(--emerald); color: #000; font-size: .72rem; font-weight: 700;
            padding: .2rem .55rem; border-radius: 5px;
            opacity: 0; transform: translateX(5px); transition: all .2s var(--ease); pointer-events: none;
        }
        .copy-tip.show { opacity: 1; transform: translateX(0); }

        /* ========= DEMO LINK ========= */
        .demo-row { display: flex; justify-content: flex-end; margin-bottom: .5rem; }
        .demo-link {
            font-size: .78rem; color: var(--primary); cursor: pointer;
            font-weight: 600; display: inline-flex; align-items: center; gap: .3rem;
            transition: color .2s;
        }
        .demo-link:hover { color: #818cf8; text-decoration: underline; }

        /* ========= MOBILE HEADER ========= */
        .mob-hd {
            display: none; background: var(--sidebar);
            border-bottom: 1px solid var(--border);
            padding: .9rem 1.25rem; justify-content: space-between; align-items: center;
        }
        .mob-hd select { width: auto; padding: .4rem .8rem; font-size: .82rem; }

        /* ========= RESPONSIVE ========= */
        @media (max-width: 860px) {
            .wrap { grid-template-columns: 1fr; }
            aside { display: none; }
            .mob-hd { display: flex; }
            main { padding: 1.25rem; }
            .card { padding: 1.4rem; }
            .fg-row { grid-template-columns: 1fr; }
        }
    </style>
</head>
<body>

<!-- Mobile Header -->
<div class="mob-hd">
    <div class="brand-name" style="font-size:1.2rem;">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="color:var(--primary)"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
        CryptoToolkit
    </div>
    <select onchange="location.href='?tool='+this.value">
        <?php foreach (['caesar'=>'Caesar Cipher','xor'=>'XOR Cipher','sha256'=>'SHA-256 Hash','rsa'=>'RSA Cryptosystem','signature'=>'Digital Signature'] as $v=>$l): ?>
            <option value="<?= $v ?>" <?= $tool===$v?'selected':'' ?>><?= $l ?></option>
        <?php endforeach; ?>
    </select>
</div>

<div class="wrap">

    <!-- ===== SIDEBAR ===== -->
    <aside>
        <div>
            <div class="brand">
                <div class="brand-name">
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="color:var(--primary)"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                    CryptoToolkit
                </div>
                <div class="brand-sub">Super Cryptography App</div>
            </div>

            <nav class="nav">
                <?php
                $nav_items = [
                    'caesar'    => ['Caesar Cipher',        '<circle cx="12" cy="12" r="10"/><path d="M8 12h8M12 8l4 4-4 4"/>',                  ''],
                    'xor'       => ['XOR Cipher',           '<path d="M4 12h16M12 4v16"/><path d="M8 8l8 8M16 8l-8 8"/>',                       ''],
                    'sha256'    => ['SHA-256 Generator',    '<path d="M12 2v20M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"/>',           ''],
                    'rsa'       => ['RSA Generator & Encrypt','<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',''],
                    'signature' => ['Digital Signature',   '<path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/>', '+10'],
                ];
                foreach ($nav_items as $slug => [$label, $icon, $badge]): ?>
                <a href="?tool=<?= $slug ?>" class="nav-item <?= $tool===$slug ? 'active' : '' ?>">
                    <svg class="ni" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><?= $icon ?></svg>
                    <?= $label ?>
                    <?php if ($badge): ?><span class="nav-badge"><?= $badge ?></span><?php endif; ?>
                </a>
                <?php endforeach; ?>
            </nav>
        </div>

        <div class="sidebar-footer">
            <p>UTS Kriptografi (PjBL)</p>
            <p style="margin-top:.25rem;">Dibuat oleh:<br><strong>Aditia Pratama</strong></p>
            <p style="margin-top:.5rem; font-size:.72rem; color:var(--dark);">Teknik Informatika — Sem. 6</p>
        </div>
    </aside>

    <!-- ===== MAIN ===== -->
    <main>
        <?php
        $titles = [
            'caesar'    => ['Caesar Cipher',               'Enkripsi & dekripsi teks dengan metode pergeseran huruf (substitusi monoalfabetik). Kunci = jumlah pergeseran (1–25).'],
            'xor'       => ['XOR Cipher',                  'Operasi bitwise A ⊕ B = C dan C ⊕ B = A (involusi). Output enkripsi ditampilkan dalam format Hexadecimal.'],
            'sha256'    => ['SHA-256 Hashing Generator',   'Fungsi hash satu arah (one-way). Tidak dapat didekripsi. Mendukung Salt & HMAC-SHA256 untuk keamanan ekstra.'],
            'rsa'       => ['RSA Cryptosystem (OpenSSL)',  'Kriptografi asimetris: Public Key untuk enkripsi, Private Key untuk dekripsi. Output Ciphertext dalam format Base64.'],
            'signature' => ['Digital Signature — Sign & Verify', 'Membuktikan keaslian dokumen (Anti-Tampering). Private Key untuk menandatangani, Public Key untuk verifikasi.'],
        ];
        [$ptitle, $pdesc] = $titles[$tool];
        ?>

        <div class="page-hd">
            <div class="page-title"><?= $ptitle ?></div>
            <div class="page-desc"><?= $pdesc ?></div>
        </div>

        <!-- Alerts -->
        <?php if ($error): ?>
        <div class="alert alert-error">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
            <span><?= htmlspecialchars($error) ?></span>
        </div>
        <?php endif; ?>
        <?php if ($warning): ?>
        <div class="alert alert-warning">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
            <span><?= htmlspecialchars($warning) ?></span>
        </div>
        <?php endif; ?>
        <?php if ($success_msg): ?>
        <div class="alert alert-success">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
            <span><?= htmlspecialchars($success_msg) ?></span>
        </div>
        <?php endif; ?>

        <!-- ===== CARD UTAMA ===== -->
        <div class="card">
        <?php switch($tool):

            // ============================================
            // A. CAESAR CIPHER
            // ============================================
            case 'caesar': ?>
            <div class="info-bar">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
                <span>Rumus: <strong>C = (P + K) mod 26</strong> untuk enkripsi, <strong>P = (C − K + 26) mod 26</strong> untuk dekripsi. Hanya huruf yang digeser; angka dan simbol tetap.</span>
            </div>
            <div class="demo-row">
                <span class="demo-link" onclick="fillDemo('caesar-msg','Kriptografi Semester Enam PjBL');document.getElementById('caesar-key').value=7;">
                    <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38"/></svg> Isi Contoh
                </span>
            </div>
            <form method="POST" action="?tool=caesar">
                <div class="fg">
                    <label for="c-msg">Pesan / Plaintext / Ciphertext</label>
                    <textarea id="c-msg" name="message" placeholder="Masukkan teks di sini..." required><?= htmlspecialchars($message) ?></textarea>
                </div>
                <div class="fg-row">
                    <div class="fg">
                        <label for="c-key">Kunci Pergeseran (1 – 25)</label>
                        <input type="number" id="c-key" name="key" value="<?= htmlspecialchars($key ?: '3') ?>" min="1" max="25" required>
                    </div>
                    <div class="fg">
                        <label for="c-act">Aksi</label>
                        <select id="c-act" name="action">
                            <option value="encrypt" <?= $action==='encrypt'?'selected':'' ?>>🔒 Enkripsi (Plaintext → Ciphertext)</option>
                            <option value="decrypt" <?= $action==='decrypt'?'selected':'' ?>>🔓 Dekripsi (Ciphertext → Plaintext)</option>
                        </select>
                    </div>
                </div>
                <button type="submit" class="btn btn-primary">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                    Proses Caesar Cipher
                </button>
            </form>
            <?php break;

            // ============================================
            // B. XOR CIPHER
            // ============================================
            case 'xor': ?>
            <div class="info-bar">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
                <span>Sifat involusi: <strong>A ⊕ B = C</strong> dan <strong>C ⊕ B = A</strong>. Enkripsi menggunakan kunci yang sama dengan dekripsi. Untuk dekripsi, paste output Hex dari enkripsi.</span>
            </div>
            <div class="demo-row">
                <span class="demo-link" onclick="fillDemo('x-msg','Kriptografi Web adalah mata kuliah yang menyenangkan!');fillDemo('x-key','KunciPjBL2026');">
                    <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38"/></svg> Isi Contoh
                </span>
            </div>
            <form method="POST" action="?tool=xor">
                <div class="fg">
                    <label for="x-msg">Pesan (Plaintext untuk enkripsi / Hex untuk dekripsi)</label>
                    <textarea id="x-msg" name="message" class="mono" placeholder="Enkripsi: teks biasa | Dekripsi: teks Hex (contoh: 6b756e6369)" required><?= htmlspecialchars($message) ?></textarea>
                </div>
                <div class="fg-row">
                    <div class="fg">
                        <label for="x-key">Kunci XOR (String bebas)</label>
                        <input type="text" id="x-key" name="key" value="<?= htmlspecialchars($key) ?>" placeholder="Contoh: KunciRahasia123" required>
                    </div>
                    <div class="fg">
                        <label for="x-act">Aksi</label>
                        <select id="x-act" name="action">
                            <option value="encrypt" <?= $action==='encrypt'?'selected':'' ?>>🔒 Enkripsi (Plain → Hex)</option>
                            <option value="decrypt" <?= $action==='decrypt'?'selected':'' ?>>🔓 Dekripsi (Hex → Plain)</option>
                        </select>
                    </div>
                </div>
                <button type="submit" class="btn btn-primary">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>
                    Proses XOR Cipher
                </button>
            </form>
            <?php break;

            // ============================================
            // C. SHA-256 HASHING
            // ============================================
            case 'sha256': ?>
            <div class="info-bar">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
                <span>Fungsi hash <strong>satu arah</strong> — tidak bisa dibalik. Efek Avalanche: ubah 1 karakter maka seluruh hash berubah total. HMAC-SHA256 lebih aman untuk autentikasi.</span>
            </div>
            <div class="demo-row">
                <span class="demo-link" onclick="fillDemo('h-msg','Aditia Pratama - UTS Kriptografi 2026');fillDemo('h-salt','GaramRahasia');document.getElementById('h-hmac').checked=true;">
                    <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38"/></svg> Isi Contoh
                </span>
            </div>
            <form method="POST" action="?tool=sha256">
                <div class="fg">
                    <label for="h-msg">Data yang akan di-Hash</label>
                    <textarea id="h-msg" name="message" placeholder="Masukkan teks, password, atau dokumen..." required><?= htmlspecialchars($message) ?></textarea>
                </div>
                <div class="fg-row">
                    <div class="fg">
                        <label for="h-salt">Salt (Opsional — untuk keamanan tambahan)</label>
                        <input type="text" id="h-salt" name="salt" value="<?= htmlspecialchars($salt) ?>" placeholder="Contoh: s3cur3_salt_2026">
                    </div>
                    <div class="fg fg-check">
                        <input type="checkbox" id="h-hmac" name="use_hmac" value="1" <?= $use_hmac?'checked':'' ?>>
                        <label for="h-hmac">Gunakan Mode HMAC-SHA256 <small style="color:var(--muted)">(Salt wajib diisi)</small></label>
                    </div>
                </div>
                <button type="submit" class="btn btn-primary">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 8v8M8 12h8"/></svg>
                    Generate SHA-256 Hash
                </button>
            </form>
            <?php break;

            // ============================================
            // D. RSA CRYPTOSYSTEM
            // ============================================
            case 'rsa': ?>
            <div class="sub-nav">
                <button class="snb <?= $rsa_action==='generate'?'active':'' ?>" onclick="showPanel('rsa','generate',this)">1. Generate Keypair</button>
                <button class="snb <?= $rsa_action==='encrypt'?'active':'' ?>"  onclick="showPanel('rsa','encrypt',this)">2. RSA Encrypt</button>
                <button class="snb <?= $rsa_action==='decrypt'?'active':'' ?>"  onclick="showPanel('rsa','decrypt',this)">3. RSA Decrypt</button>
            </div>

            <!-- Generate -->
            <div id="rsa-generate" style="display:<?= $rsa_action==='generate'?'block':'none' ?>">
                <div class="info-bar">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
                    <span>Generate dulu keypair RSA, lalu salin <strong>Public Key</strong> ke tab Encrypt dan <strong>Private Key</strong> ke tab Decrypt.</span>
                </div>
                <form method="POST" action="?tool=rsa">
                    <input type="hidden" name="rsa_action" value="generate">
                    <div class="fg">
                        <label>Ukuran Kunci (Key Bits)</label>
                        <select name="key_bits">
                            <option value="1024" <?= $key_bits==='1024'?'selected':'' ?>>1024-bit — Cepat (demo)</option>
                            <option value="2048" <?= $key_bits==='2048'?'selected':'' ?>>2048-bit — Standar ✅ Rekomendasi</option>
                            <option value="4096" <?= $key_bits==='4096'?'selected':'' ?>>4096-bit — Sangat Aman (lambat)</option>
                        </select>
                    </div>
                    <button type="submit" class="btn btn-primary">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>
                        Generate RSA Keypair Baru
                    </button>
                </form>
                <?php if ($rsa_action==='generate' && $public_key && $private_key): ?>
                <div style="margin-top:1.75rem">
                    <div class="fg"><?= keybox('rsa-pub', 'PUBLIC KEY — untuk Enkripsi (boleh dibagikan)', $public_key) ?></div>
                    <div class="fg"><?= keybox('rsa-priv', 'PRIVATE KEY — untuk Dekripsi (RAHASIA!)', $private_key) ?></div>
                </div>
                <?php endif; ?>
            </div>

            <!-- Encrypt -->
            <div id="rsa-encrypt" style="display:<?= $rsa_action==='encrypt'?'block':'none' ?>">
                <form method="POST" action="?tool=rsa">
                    <input type="hidden" name="rsa_action" value="encrypt">
                    <div class="fg">
                        <label>Pesan Plaintext</label>
                        <textarea name="message" placeholder="Pesan yang ingin dienkripsi..." required><?= htmlspecialchars($message) ?></textarea>
                    </div>
                    <div class="fg">
                        <label>Public Key (Format PEM)</label>
                        <textarea name="public_key" class="mono" rows="5" placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----" required><?= htmlspecialchars($public_key) ?></textarea>
                    </div>
                    <button type="submit" class="btn btn-primary">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                        Enkripsi dengan RSA
                    </button>
                </form>
            </div>

            <!-- Decrypt -->
            <div id="rsa-decrypt" style="display:<?= $rsa_action==='decrypt'?'block':'none' ?>">
                <form method="POST" action="?tool=rsa">
                    <input type="hidden" name="rsa_action" value="decrypt">
                    <div class="fg">
                        <label>Ciphertext (Format Base64)</label>
                        <textarea name="message" class="mono" placeholder="Paste ciphertext Base64 hasil enkripsi..." required><?= htmlspecialchars($message) ?></textarea>
                    </div>
                    <div class="fg">
                        <label>Private Key (Format PEM)</label>
                        <textarea name="private_key" class="mono" rows="5" placeholder="-----BEGIN RSA PRIVATE KEY-----&#10;...&#10;-----END RSA PRIVATE KEY-----" required><?= htmlspecialchars($private_key) ?></textarea>
                    </div>
                    <button type="submit" class="btn btn-green">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></svg>
                        Dekripsi dengan RSA
                    </button>
                </form>
            </div>
            <?php break;

            // ============================================
            // E. DIGITAL SIGNATURE
            // ============================================
            case 'signature': ?>
            <div class="sub-nav">
                <button class="snb <?= $sig_action==='generate'?'active':'' ?>" onclick="showPanel('sig','generate',this)">1. Generate Keypair</button>
                <button class="snb <?= $sig_action==='sign'?'active':'' ?>"     onclick="showPanel('sig','sign',this)">2. Tanda Tangani</button>
                <button class="snb <?= $sig_action==='verify'?'active':'' ?>"   onclick="showPanel('sig','verify',this)">3. Verifikasi</button>
            </div>

            <!-- Generate -->
            <div id="sig-generate" style="display:<?= $sig_action==='generate'?'block':'none' ?>">
                <div class="info-bar">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
                    <span>Generate keypair RSA terlebih dahulu. <strong>Private Key</strong> digunakan untuk <em>menandatangani</em>, <strong>Public Key</strong> dibagikan untuk <em>verifikasi</em>.</span>
                </div>
                <form method="POST" action="?tool=signature">
                    <input type="hidden" name="sig_action" value="generate">
                    <button type="submit" class="btn btn-primary">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>
                        Generate RSA Keypair Baru
                    </button>
                </form>
                <?php if ($sig_action==='generate' && $public_key && $private_key): ?>
                <div style="margin-top:1.75rem">
                    <div class="fg"><?= keybox('sig-pub', 'PUBLIC KEY — Bagikan ke verifikator', $public_key) ?></div>
                    <div class="fg"><?= keybox('sig-priv', 'PRIVATE KEY — Gunakan untuk tanda tangan (RAHASIA!)', $private_key) ?></div>
                </div>
                <?php endif; ?>
            </div>

            <!-- Sign -->
            <div id="sig-sign" style="display:<?= $sig_action==='sign'?'block':'none' ?>">
                <div class="demo-row">
                    <span class="demo-link" onclick="fillDemo('ss-msg','Transfer ke Budi: Rp 5.000.000 — Tanggal: <?= date('d/m/Y') ?>');">
                        <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38"/></svg> Isi Contoh
                    </span>
                </div>
                <form method="POST" action="?tool=signature">
                    <input type="hidden" name="sig_action" value="sign">
                    <div class="fg">
                        <label>Isi Dokumen / Surat / Transaksi</label>
                        <textarea id="ss-msg" name="message" placeholder="Contoh: Surat kuasa atau transaksi keuangan..." required><?= htmlspecialchars($message) ?></textarea>
                    </div>
                    <div class="fg">
                        <label>Private Key Anda (Format PEM)</label>
                        <textarea name="private_key" class="mono" rows="5" placeholder="-----BEGIN RSA PRIVATE KEY-----&#10;...&#10;-----END RSA PRIVATE KEY-----" required><?= htmlspecialchars($private_key) ?></textarea>
                    </div>
                    <button type="submit" class="btn btn-primary">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>
                        Tanda Tangani Dokumen (Sign)
                    </button>
                </form>
            </div>

            <!-- Verify -->
            <div id="sig-verify" style="display:<?= $sig_action==='verify'?'block':'none' ?>">
                <form method="POST" action="?tool=signature">
                    <input type="hidden" name="sig_action" value="verify">
                    <div class="fg">
                        <label>Isi Dokumen yang Diterima</label>
                        <textarea name="message" placeholder="Paste isi dokumen asli yang ingin diverifikasi..." required><?= htmlspecialchars($message) ?></textarea>
                    </div>
                    <div class="fg">
                        <label>Signature Digital (Base64)</label>
                        <textarea name="signature" class="mono" placeholder="Paste signature Base64 di sini..." required><?= htmlspecialchars($signature) ?></textarea>
                    </div>
                    <div class="fg">
                        <label>Public Key Pengirim (Format PEM)</label>
                        <textarea name="public_key" class="mono" rows="5" placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----" required><?= htmlspecialchars($public_key) ?></textarea>
                    </div>
                    <button type="submit" class="btn btn-green">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M9 12l2 2 4-4m6 2a9 9 0 1 1-18 0 9 9 0 0 1 18 0z"/></svg>
                        Verifikasi Keaslian Dokumen
                    </button>
                </form>
            </div>
            <?php break;

        endswitch; ?>

            <!-- ===== OUTPUT RESULT ===== -->
            <?php if ($output !== null && $_SERVER['REQUEST_METHOD']==='POST'): ?>
            <div class="result-wrap">
                <div class="result-label">
                    <span>Output Hasil</span>
                    <span style="font-size:.75rem;color:var(--muted)"><?= strlen((string)$output) ?> karakter</span>
                </div>
                <div class="result-box">
                    <div class="result-text" id="res-out"><?= htmlspecialchars((string)$output) ?></div>
                    <button class="btn-copy" onclick="copyEl('res-out')" title="Salin Hasil">
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                    </button>
                    <div class="copy-tip" id="res-out-tip">Tersalin!</div>
                </div>
            </div>
            <?php endif; ?>

        </div><!-- /card -->
    </main>
</div>

<?php
// Helper: render readonly textarea + copy button untuk public/private key
function keybox(string $id, string $lbl, string $val): string {
    $escaped = htmlspecialchars($val);
    return "
    <label>{$lbl}</label>
    <div style='position:relative'>
        <textarea class='mono' id='{$id}' rows='5' readonly style='padding-right:3rem'>{$escaped}</textarea>
        <button type='button' class='btn-copy' onclick=\"copyEl('{$id}')\" title='Salin'>
            <svg width='14' height='14' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'><rect x='9' y='9' width='13' height='13' rx='2'/><path d='M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1'/></svg>
        </button>
        <div class='copy-tip' id='{$id}-tip'>Tersalin!</div>
    </div>";
}
?>

<script>
// Salin teks dari elemen (textarea/div)
function copyEl(id) {
    const el  = document.getElementById(id);
    const tip = document.getElementById(id + '-tip');
    const txt = (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') ? el.value : el.innerText;
    navigator.clipboard.writeText(txt).then(() => {
        if (tip) { tip.classList.add('show'); setTimeout(() => tip.classList.remove('show'), 2000); }
    }).catch(() => {
        // Fallback untuk browser lama
        el.select && el.select();
        document.execCommand('copy');
    });
}

// Isi field demo
function fillDemo(id, val) {
    const el = document.getElementById(id);
    if (el) el.value = val;
}

// Mobile nav
function navigateToTool(val) { location.href = '?tool=' + val; }

// Tampilkan panel tab (RSA & Signature)
function showPanel(prefix, mode, btn) {
    // Sembunyikan semua panel dengan prefix yg sama
    document.querySelectorAll('[id^="' + prefix + '-"]').forEach(p => p.style.display = 'none');
    // Nonaktifkan semua tombol di sub-nav yang sama
    btn.closest('.sub-nav').querySelectorAll('.snb').forEach(b => b.classList.remove('active'));
    // Tampilkan panel & aktifkan tombol
    const panel = document.getElementById(prefix + '-' + mode);
    if (panel) panel.style.display = 'block';
    btn.classList.add('active');
}
</script>
</body>
</html>
