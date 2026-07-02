<?php
/**
 * UTS Kriptografi - Pembelajaran Berbasis Proyek (PjBL)
 * Nama    : Aditia Pratama
 * Deskripsi: Super App Kriptografi Terpadu (Single File Application)
 * Fitur   : Caesar Cipher, XOR Cipher, SHA-256, RSA OpenSSL, Digital Signature
 */

// ============================================================
// 0. EMBED openssl.cnf ke file sementara
// ============================================================
function get_openssl_config() {
    $localConfig = __DIR__ . '/openssl.cnf';
    if (file_exists($localConfig)) return $localConfig;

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

function caesar_cipher(string $text, int $key, bool $is_encrypt): string {
    $result = "";
    $shift = $key % 26;
    if (!$is_encrypt) $shift = -$shift;
    if ($shift < 0) $shift += 26;
    for ($i = 0; $i < strlen($text); $i++) {
        $char = $text[$i];
        if (ctype_upper($char))       $result .= chr((ord($char) - ord('A') + $shift) % 26 + ord('A'));
        elseif (ctype_lower($char))   $result .= chr((ord($char) - ord('a') + $shift) % 26 + ord('a'));
        else                          $result .= $char;
    }
    return $result;
}

function xor_cipher(string $text, string $key): string {
    $output = '';
    $keyLen = strlen($key);
    if ($keyLen === 0) return $text;
    for ($i = 0; $i < strlen($text); $i++) {
        $output .= $text[$i] ^ $key[$i % $keyLen];
    }
    return $output;
}

function sha256_hash(string $text, string $salt = '', bool $use_hmac = false): string {
    if ($use_hmac && $salt !== '') return hash_hmac('sha256', $text, $salt);
    if ($salt !== '') return hash('sha256', $text . $salt);
    return hash('sha256', $text);
}

function generate_rsa_keys(int $key_bits = 2048): array {
    $configPath = get_openssl_config();
    $config = [
        "digest_alg"       => "sha256",
        "private_key_bits" => $key_bits,
        "private_key_type" => OPENSSL_KEYTYPE_RSA,
        "config"           => $configPath,
    ];
    $res = openssl_pkey_new($config);
    if (!$res) {
        $err = '';
        while ($msg = openssl_error_string()) $err .= $msg . ' ';
        return ['error' => 'Gagal generate RSA Keypair: ' . ($err ?: 'OpenSSL tidak tersedia.')];
    }
    openssl_pkey_export($res, $private_key, null, $config);
    $key_details = openssl_pkey_get_details($res);
    return ['public' => $key_details['key'], 'private' => $private_key];
}

function rsa_encrypt(string $text, string $public_key_pem): array {
    $pubkey = openssl_pkey_get_public($public_key_pem);
    if (!$pubkey) return ['error' => 'Public Key tidak valid! Pastikan format PEM benar.'];
    $encrypted = '';
    if (!openssl_public_encrypt($text, $encrypted, $pubkey))
        return ['error' => 'Gagal enkripsi RSA. Pesan mungkin terlalu panjang. ' . openssl_error_string()];
    return ['success' => base64_encode($encrypted)];
}

function rsa_decrypt(string $ciphertext_b64, string $private_key_pem): array {
    $privkey = openssl_pkey_get_private($private_key_pem);
    if (!$privkey) return ['error' => 'Private Key tidak valid! Pastikan format PEM benar.'];
    $ciphertext = base64_decode($ciphertext_b64, true);
    if ($ciphertext === false || strlen($ciphertext) === 0)
        return ['error' => 'Format Ciphertext bukan Base64 yang valid!'];
    $decrypted = '';
    if (!openssl_private_decrypt($ciphertext, $decrypted, $privkey))
        return ['error' => 'Gagal dekripsi RSA. Pastikan Private Key cocok dengan Public Key.'];
    return ['success' => $decrypted];
}

function sign_document(string $data, string $private_key_pem): array {
    $privkey = openssl_pkey_get_private($private_key_pem);
    if (!$privkey) return ['error' => 'Private Key tidak valid!'];
    $signature = '';
    if (!openssl_sign($data, $signature, $privkey, OPENSSL_ALGO_SHA256))
        return ['error' => 'Gagal menandatangani dokumen: ' . openssl_error_string()];
    return ['success' => base64_encode($signature)];
}

function verify_document(string $data, string $signature_b64, string $public_key_pem): array {
    $pubkey = openssl_pkey_get_public($public_key_pem);
    if (!$pubkey) return ['error' => 'Public Key tidak valid!'];
    $signature = base64_decode($signature_b64, true);
    if ($signature === false || strlen($signature) === 0)
        return ['error' => 'Format Signature bukan Base64 yang valid!'];
    $status = openssl_verify($data, $signature, $pubkey, OPENSSL_ALGO_SHA256);
    if ($status === 1)  return ['success' => '✅ DOKUMEN SAH! Tanda tangan valid — isi dokumen tidak dimodifikasi.'];
    if ($status === 0)  return ['warning' => '❌ TANDA TANGAN TIDAK VALID! Dokumen telah dimodifikasi atau Public Key salah.'];
    return ['error' => 'Terjadi kesalahan verifikasi: ' . openssl_error_string()];
}

// ============================================================
// 2. ROUTING
// ============================================================
$tool = $_GET['tool'] ?? 'caesar';
$allowed_tools = ['caesar', 'xor', 'sha256', 'rsa', 'signature'];
if (!in_array($tool, $allowed_tools, true)) $tool = 'caesar';

$output = $error = $warning = $success_msg = null;
$message = $key = $salt = $public_key = $private_key = $signature_val = '';
$action = 'encrypt';
$use_hmac = false;
$key_bits = '2048';
$rsa_action = 'generate';
$sig_action = 'sign';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    switch ($tool) {
        case 'caesar':
            $message = trim($_POST['message'] ?? '');
            $key     = $_POST['key'] ?? '3';
            $action  = $_POST['action'] ?? 'encrypt';
            if ($message === '') $error = 'Pesan tidak boleh kosong.';
            elseif (!is_numeric($key) || (int)$key < 1 || (int)$key > 25) $error = 'Kunci harus angka antara 1–25.';
            else $output = caesar_cipher($message, (int)$key, $action === 'encrypt');
            break;

        case 'xor':
            $message = trim($_POST['message'] ?? '');
            $key     = $_POST['key'] ?? '';
            $action  = $_POST['action'] ?? 'encrypt';
            if ($message === '' || $key === '') { $error = 'Pesan dan Kunci wajib diisi.'; break; }
            if ($action === 'encrypt') {
                $output = bin2hex(xor_cipher($message, $key));
            } else {
                $clean_hex = preg_replace('/\s+/', '', $message);
                if (!ctype_xdigit($clean_hex) || strlen($clean_hex) % 2 !== 0)
                    $error = 'Input dekripsi harus Hexadecimal valid.';
                else
                    $output = xor_cipher(hex2bin($clean_hex), $key);
            }
            break;

        case 'sha256':
            $message  = trim($_POST['message'] ?? '');
            $salt     = $_POST['salt'] ?? '';
            $use_hmac = isset($_POST['use_hmac']);
            if ($message === '') $error = 'Data tidak boleh kosong.';
            else $output = sha256_hash($message, $salt, $use_hmac);
            break;

        case 'rsa':
            $rsa_action  = $_POST['rsa_action'] ?? 'generate';
            $key_bits    = $_POST['key_bits'] ?? '2048';
            $public_key  = trim($_POST['public_key'] ?? '');
            $private_key = trim($_POST['private_key'] ?? '');
            $message     = trim($_POST['message'] ?? '');
            if ($rsa_action === 'generate') {
                $res = generate_rsa_keys((int)$key_bits);
                if (isset($res['error'])) $error = $res['error'];
                else { $public_key = $res['public']; $private_key = $res['private']; $success_msg = "✅ Keypair RSA {$key_bits}-bit berhasil di-generate!"; }
            } elseif ($rsa_action === 'encrypt') {
                if ($message === '' || $public_key === '') { $error = 'Pesan dan Public Key wajib diisi.'; break; }
                $res = rsa_encrypt($message, $public_key);
                isset($res['error']) ? $error = $res['error'] : $output = $res['success'];
            } elseif ($rsa_action === 'decrypt') {
                if ($message === '' || $private_key === '') { $error = 'Ciphertext dan Private Key wajib diisi.'; break; }
                $res = rsa_decrypt($message, $private_key);
                isset($res['error']) ? $error = $res['error'] : $output = $res['success'];
            }
            break;

        case 'signature':
            $sig_action  = $_POST['sig_action'] ?? 'sign';
            $message     = trim($_POST['message'] ?? '');
            $signature_val = trim($_POST['signature'] ?? '');
            $public_key  = trim($_POST['public_key'] ?? '');
            $private_key = trim($_POST['private_key'] ?? '');
            if ($sig_action === 'generate') {
                $res = generate_rsa_keys(2048);
                if (isset($res['error'])) $error = $res['error'];
                else { $public_key = $res['public']; $private_key = $res['private']; $success_msg = '✅ Keypair RSA berhasil di-generate untuk Digital Signature!'; }
            } elseif ($sig_action === 'sign') {
                if ($message === '' || $private_key === '') { $error = 'Isi Dokumen dan Private Key wajib diisi.'; break; }
                $res = sign_document($message, $private_key);
                isset($res['error']) ? $error = $res['error'] : $output = $res['success'];
            } elseif ($sig_action === 'verify') {
                if ($message === '' || $signature_val === '' || $public_key === '') { $error = 'Semua field wajib diisi.'; break; }
                $res = verify_document($message, $signature_val, $public_key);
                if (isset($res['error'])) $error = $res['error'];
                elseif (isset($res['warning'])) $warning = $res['warning'];
                else $success_msg = $res['success'];
            }
            break;
    }
}

// Helper: keybox readonly textarea + copy button
function keybox(string $id, string $lbl, string $val): string {
    $escaped = htmlspecialchars($val);
    return "
    <div class='ct-fg'>
      <label class='ct-label'>{$lbl}</label>
      <div style='position:relative'>
        <textarea class='ct-textarea ct-mono' id='{$id}' rows='5' readonly style='padding-right:3rem'>{$escaped}</textarea>
        <button type='button' class='ct-copy-btn' onclick=\"copyEl('{$id}')\" title='Salin'>
          <svg width='13' height='13' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'><rect x='9' y='9' width='13' height='13' rx='2'/><path d='M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1'/></svg>
        </button>
        <div class='ct-copy-tip' id='{$id}-tip'>Tersalin!</div>
      </div>
    </div>";
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CryptoToolk — Super App Kriptografi</title>
<meta name="description" content="Aplikasi Web Kriptografi Terpadu: Caesar, XOR, SHA-256, RSA, Digital Signature">
<meta name="author" content="Aditia Pratama">
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=Syne:wght@400;600;700&display=swap" rel="stylesheet">
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}

:root {
    --bg:      #0d0e0f;
    --sidebar: #111213;
    --card:    #111213;
    --border:  #2a2b2d;
    --gold:    #c9a84c;
    --gold-h:  #dab95a;
    --text:    #e8e4dc;
    --muted:   #666;
    --mono:    'IBM Plex Mono', monospace;
    --sans:    'Syne', sans-serif;
    --radius:  6px;
}

body {
    font-family: var(--sans);
    background: #0d0e0f;
    color: var(--text);
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    position: relative;
    overflow-x: hidden;
}

/* ===== ETHEREAL SHADOW BACKGROUND ===== */
#ct-bg-canvas {
    position: fixed;
    inset: 0;
    width: 100%;
    height: 100%;
    z-index: 0;
    pointer-events: none;
}
/* Ensure all content sits above background */
.ct-mob-hd,
.ct-wrap { position: relative; z-index: 1; }

/* ===== LAYOUT ===== */
.ct-wrap {
    display: flex;
    min-height: 100vh;
}

/* ===== SIDEBAR ===== */
.ct-sidebar {
    width: 200px;
    flex-shrink: 0;
    background: rgba(17, 18, 19, 0.82);
    backdrop-filter: blur(16px);
    -webkit-backdrop-filter: blur(16px);
    border-right: 1px solid var(--border);
    padding: 24px 0;
    display: flex;
    flex-direction: column;
    position: sticky;
    top: 0;
    height: 100vh;
    overflow-y: auto;
}

.ct-logo {
    padding: 0 18px 20px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 16px;
}
.ct-logo-title {
    font-size: 15px;
    font-weight: 700;
    color: var(--text);
    letter-spacing: -0.3px;
    line-height: 1.2;
}
.ct-logo-title span { color: var(--gold); }
.ct-logo-sub {
    font-family: var(--mono);
    font-size: 9px;
    color: var(--muted);
    letter-spacing: 0.08em;
    margin-top: 3px;
    text-transform: uppercase;
}

.ct-nav {
    display: flex;
    flex-direction: column;
    flex-grow: 1;
}
.ct-nav-item {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 9px 18px;
    font-size: 13px;
    color: var(--muted);
    text-decoration: none;
    border-left: 2px solid transparent;
    font-weight: 400;
    transition: all 0.15s;
    white-space: nowrap;
}
.ct-nav-item:hover { color: #aaa; background: #181919; }
.ct-nav-item.active {
    color: var(--text);
    background: #1a1b1c;
    border-left-color: var(--gold);
}
.ct-nav-item svg { flex-shrink: 0; opacity: 0.7; }
.ct-nav-item.active svg { opacity: 1; color: var(--gold); }
.ct-nav-badge {
    margin-left: auto;
    background: rgba(201,168,76,0.13);
    color: var(--gold);
    font-size: 10px;
    font-family: var(--mono);
    padding: 1px 6px;
    border-radius: 3px;
    border: 1px solid rgba(201,168,76,0.25);
}

.ct-sidebar-footer {
    margin-top: auto;
    padding: 16px 18px;
    border-top: 1px solid var(--border);
    font-size: 11px;
    color: #444;
    line-height: 1.6;
}
.ct-sidebar-footer strong { color: var(--muted); font-weight: 600; display: block; }

/* ===== MAIN ===== */
.ct-main {
    flex: 1;
    padding: 36px 40px;
    max-width: 860px;
}

.ct-page-hd { margin-bottom: 28px; }
.ct-page-title {
    font-size: 26px;
    font-weight: 700;
    color: var(--text);
    letter-spacing: -0.5px;
    line-height: 1;
    margin-bottom: 6px;
}
.ct-page-desc {
    font-size: 12px;
    color: var(--muted);
    font-family: var(--mono);
}

/* ===== INFO BAR ===== */
.ct-info {
    background: #161718;
    border: 1px solid var(--border);
    border-left: 3px solid var(--gold);
    padding: 10px 14px;
    border-radius: 0 var(--radius) var(--radius) 0;
    font-family: var(--mono);
    font-size: 11.5px;
    color: #888;
    margin-bottom: 24px;
    display: flex;
    align-items: flex-start;
    gap: 8px;
    line-height: 1.55;
}
.ct-info svg { flex-shrink: 0; margin-top: 1px; color: var(--gold); }
.ct-info code { color: var(--gold); }

/* ===== ALERTS ===== */
.ct-alert {
    padding: 10px 14px;
    border-radius: var(--radius);
    margin-bottom: 20px;
    font-size: 13px;
    font-family: var(--mono);
    border: 1px solid transparent;
    display: flex;
    align-items: flex-start;
    gap: 8px;
    line-height: 1.5;
}
.ct-alert svg { flex-shrink: 0; margin-top: 1px; }
.ct-alert-error   { background: rgba(239,68,68,.07);   border-color: rgba(239,68,68,.2);   color: #fca5a5; }
.ct-alert-success { background: rgba(16,185,129,.07);  border-color: rgba(16,185,129,.2);  color: #6ee7b7; }
.ct-alert-warning { background: rgba(245,158,11,.07);  border-color: rgba(245,158,11,.2);  color: #fde68a; }

/* ===== FORM ===== */
.ct-fg { margin-bottom: 16px; }
.ct-fg-row {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 16px;
    margin-bottom: 16px;
}
.ct-fg-check {
    display: flex;
    align-items: center;
    gap: 8px;
    padding-top: 20px;
}
.ct-fg-check input[type=checkbox] {
    width: 16px; height: 16px;
    accent-color: var(--gold);
    cursor: pointer;
}

.ct-label {
    font-family: var(--mono);
    font-size: 10px;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--muted);
    margin-bottom: 7px;
    display: block;
}
.ct-fg-check .ct-label {
    margin-bottom: 0;
    text-transform: none;
    font-size: 12px;
    letter-spacing: 0;
    cursor: pointer;
    color: #aaa;
}

.ct-textarea,
.ct-input,
.ct-select {
    width: 100%;
    background: #0d0e0f;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    color: var(--text);
    font-family: var(--sans);
    font-size: 13px;
    padding: 10px 13px;
    outline: none;
    transition: border-color 0.15s;
}
.ct-textarea {
    resize: vertical;
    min-height: 110px;
    line-height: 1.6;
}
.ct-textarea:focus,
.ct-input:focus,
.ct-select:focus {
    border-color: rgba(201,168,76,0.35);
}
.ct-textarea::placeholder,
.ct-input::placeholder { color: #333; }
.ct-mono { font-family: var(--mono) !important; font-size: 12px !important; }

.ct-select {
    cursor: pointer;
    appearance: none;
    background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='11' height='11' viewBox='0 0 24 24' fill='none' stroke='%23666' stroke-width='2'%3E%3Cpath d='M6 9l6 6 6-6'/%3E%3C/svg%3E");
    background-repeat: no-repeat;
    background-position: right 11px center;
    background-color: #0d0e0f;
}

/* ===== BUTTONS ===== */
.ct-btn {
    width: 100%;
    background: var(--gold);
    color: #0d0e0f;
    border: none;
    border-radius: var(--radius);
    padding: 12px 20px;
    font-family: var(--sans);
    font-size: 13px;
    font-weight: 700;
    cursor: pointer;
    letter-spacing: 0.02em;
    transition: background 0.15s, transform 0.1s;
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 7px;
}
.ct-btn:hover { background: var(--gold-h); }
.ct-btn:active { transform: scale(0.99); }
.ct-btn-green {
    background: #1a6644;
    color: #6ee7b7;
    border: 1px solid rgba(110,231,183,0.2);
}
.ct-btn-green:hover { background: #1e7a50; }

/* ===== SUB-NAV ===== */
.ct-subnav {
    display: flex;
    gap: 4px;
    background: #0d0e0f;
    padding: 4px;
    border-radius: 8px;
    border: 1px solid var(--border);
    margin-bottom: 24px;
}
.ct-snb {
    flex: 1;
    background: transparent;
    border: none;
    color: var(--muted);
    padding: 7px 10px;
    border-radius: 5px;
    font-weight: 700;
    font-size: 11px;
    cursor: pointer;
    transition: all 0.15s;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    font-family: var(--sans);
}
.ct-snb.active {
    background: var(--gold);
    color: #0d0e0f;
}
.ct-snb:hover:not(.active) { color: #aaa; background: #1a1b1c; }

/* ===== DEMO LINK ===== */
.ct-demo-row { display: flex; justify-content: flex-end; margin-bottom: 10px; }
.ct-demo-link {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--gold);
    cursor: pointer;
    opacity: 0.7;
    transition: opacity 0.15s;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    text-decoration: none;
}
.ct-demo-link:hover { opacity: 1; }

/* ===== RESULT ===== */
.ct-result {
    margin-top: 20px;
    background: #0d0e0f;
    border: 1px solid rgba(201,168,76,0.25);
    border-radius: var(--radius);
    padding: 14px 42px 14px 14px;
    position: relative;
}
.ct-result-label {
    font-family: var(--mono);
    font-size: 10px;
    letter-spacing: 0.1em;
    color: var(--muted);
    text-transform: uppercase;
    margin-bottom: 8px;
    display: flex;
    justify-content: space-between;
    align-items: center;
}
.ct-result-text {
    font-family: var(--mono);
    font-size: 12.5px;
    color: var(--gold);
    word-break: break-all;
    white-space: pre-wrap;
    line-height: 1.7;
}

/* ===== COPY BUTTON ===== */
.ct-copy-btn {
    position: absolute;
    top: 10px;
    right: 10px;
    background: #1a1b1c;
    border: 1px solid var(--border);
    color: var(--muted);
    border-radius: 5px;
    width: 28px;
    height: 28px;
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: all 0.15s;
}
.ct-copy-btn:hover { border-color: var(--gold); color: var(--gold); }
.ct-copy-tip {
    position: absolute;
    top: 10px;
    right: 44px;
    background: var(--gold);
    color: #0d0e0f;
    font-size: 10px;
    font-weight: 700;
    font-family: var(--mono);
    padding: 3px 8px;
    border-radius: 4px;
    opacity: 0;
    pointer-events: none;
    transition: opacity 0.2s;
    white-space: nowrap;
}
.ct-copy-tip.show { opacity: 1; }

/* ===== KEY SIZE PICKER ===== */
.ct-key-picker {
    display: flex;
    gap: 8px;
    margin-bottom: 16px;
}
.ct-key-opt {
    flex: 1;
    background: #0d0e0f;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 10px 12px;
    text-align: center;
    cursor: pointer;
    transition: all 0.15s;
}
.ct-key-opt:hover { border-color: rgba(201,168,76,0.35); }
.ct-key-opt.selected { border-color: var(--gold); background: rgba(201,168,76,0.06); }
.ct-key-opt-title { font-size: 13px; font-weight: 700; color: var(--text); }
.ct-key-opt-sub { font-family: var(--mono); font-size: 10px; color: var(--muted); margin-top: 2px; }

/* ===== MOBILE ===== */
.ct-mob-hd {
    display: none;
    background: rgba(17, 18, 19, 0.88);
    backdrop-filter: blur(16px);
    -webkit-backdrop-filter: blur(16px);
    border-bottom: 1px solid var(--border);
    padding: 12px 16px;
    align-items: center;
    justify-content: space-between;
}
.ct-mob-logo { font-size: 14px; font-weight: 700; color: var(--text); }
.ct-mob-logo span { color: var(--gold); }

@media (max-width: 768px) {
    .ct-sidebar { display: none; }
    .ct-mob-hd { display: flex; }
    .ct-main { padding: 20px 16px; }
    .ct-fg-row { grid-template-columns: 1fr; }
    .ct-subnav { flex-wrap: wrap; }
}
</style>
</head>
<body>

<!-- ===== ETHEREAL SHADOW BACKGROUND (Canvas) ===== -->
<canvas id="ct-bg-canvas" aria-hidden="true"></canvas>

<!-- Mobile Header -->
<div class="ct-mob-hd">
    <div class="ct-mob-logo">Crypto<span>Toolk</span></div>
    <select class="ct-select" style="width:auto;padding:6px 10px;font-size:12px" onchange="location.href='?tool='+this.value">
        <?php foreach (['caesar'=>'Caesar Cipher','xor'=>'XOR Cipher','sha256'=>'SHA-256','rsa'=>'RSA','signature'=>'Digital Signature'] as $v=>$l): ?>
            <option value="<?= $v ?>" <?= $tool===$v?'selected':'' ?>><?= $l ?></option>
        <?php endforeach; ?>
    </select>
</div>

<div class="ct-wrap">

<!-- ===== SIDEBAR ===== -->
<aside class="ct-sidebar">
    <div class="ct-logo">
        <div class="ct-logo-title">Crypto<span>Toolk</span></div>
        <div class="ct-logo-sub">cryptography app</div>
    </div>
    <nav class="ct-nav">
        <?php
        $nav = [
            'caesar'    => ['Caesar Cipher',          '<path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/>', ''],
            'xor'       => ['XOR Cipher',             '<path d="M4 12h16M12 4v16"/><path d="M8 8l8 8M16 8l-8 8"/>',                                                                             ''],
            'sha256'    => ['SHA-256 Generator',      '<path d="M12 2v20M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"/>',                                                                 ''],
            'rsa'       => ['RSA Generator & Encrypt','<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',                                                ''],
            'signature' => ['Digital Signature',      '<path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/>',                                              '+10'],
        ];
        foreach ($nav as $slug => [$label, $icon, $badge]):
        ?>
        <a href="?tool=<?= $slug ?>" class="ct-nav-item <?= $tool===$slug?'active':'' ?>">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><?= $icon ?></svg>
            <?= $label ?>
            <?php if ($badge): ?><span class="ct-nav-badge"><?= $badge ?></span><?php endif; ?>
        </a>
        <?php endforeach; ?>
    </nav>
    <div class="ct-sidebar-footer">
        UTS Kriptografi (PjBL)<br>
        <strong>Aditia Pratama</strong>
        Teknik Informatika — Sem. 6
    </div>
</aside>

<!-- ===== MAIN ===== -->
<main class="ct-main">
    <?php
    $titles = [
        'caesar'    => ['Caesar Cipher',                    'substitution cipher — monoalphabetic shift'],
        'xor'       => ['XOR Cipher',                       'bitwise involusi — A ⊕ B = C, C ⊕ B = A'],
        'sha256'    => ['SHA-256 Hashing Generator',        'one-way hash — tidak dapat dibalik'],
        'rsa'       => ['RSA Cryptosystem',                 'asymmetric encryption — openssl'],
        'signature' => ['Digital Signature — Sign & Verify','anti-tampering — private key sign, public key verify'],
    ];
    [$ptitle, $pdesc] = $titles[$tool];
    ?>

    <div class="ct-page-hd">
        <div class="ct-page-title"><?= $ptitle ?></div>
        <div class="ct-page-desc"><?= $pdesc ?></div>
    </div>

    <!-- Alerts -->
    <?php if ($error): ?>
    <div class="ct-alert ct-alert-error">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
        <?= htmlspecialchars($error) ?>
    </div>
    <?php endif; ?>
    <?php if ($warning): ?>
    <div class="ct-alert ct-alert-warning">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
        <?= htmlspecialchars($warning) ?>
    </div>
    <?php endif; ?>
    <?php if ($success_msg): ?>
    <div class="ct-alert ct-alert-success">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
        <?= htmlspecialchars($success_msg) ?>
    </div>
    <?php endif; ?>

    <!-- ===== CONTENT ===== -->
    <?php switch($tool):

    // ============================================
    // A. CAESAR CIPHER
    // ============================================
    case 'caesar': ?>
    <div class="ct-info">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
        <span>Rumus: <code>C = (P + K) mod 26</code> untuk enkripsi, <code>P = (C − K + 26) mod 26</code> untuk dekripsi. Hanya huruf yang digeser; angka dan simbol tetap.</span>
    </div>
    <div class="ct-demo-row">
        <a class="ct-demo-link" onclick="fillDemo('c-msg','Kriptografi Semester Enam PjBL');document.getElementById('c-key').value=7;return false;">
            ↺ isi contoh
        </a>
    </div>
    <form method="POST" action="?tool=caesar">
        <div class="ct-fg">
            <label class="ct-label" for="c-msg">Pesan / Plaintext / Ciphertext</label>
            <textarea class="ct-textarea" id="c-msg" name="message" placeholder="Masukkan teks di sini..." required><?= htmlspecialchars($message) ?></textarea>
        </div>
        <div class="ct-fg-row">
            <div class="ct-fg">
                <label class="ct-label" for="c-key">Kunci Pergeseran (1 – 25)</label>
                <input class="ct-input" type="number" id="c-key" name="key" value="<?= htmlspecialchars($key ?: '3') ?>" min="1" max="25" required>
            </div>
            <div class="ct-fg">
                <label class="ct-label" for="c-act">Aksi</label>
                <select class="ct-select" id="c-act" name="action">
                    <option value="encrypt" <?= $action==='encrypt'?'selected':'' ?>>🔒 Enkripsi (Plaintext → Ciphertext)</option>
                    <option value="decrypt" <?= $action==='decrypt'?'selected':'' ?>>🔓 Dekripsi (Ciphertext → Plaintext)</option>
                </select>
            </div>
        </div>
        <button type="submit" class="ct-btn">Proses Caesar Cipher</button>
    </form>
    <?php break;

    // ============================================
    // B. XOR CIPHER
    // ============================================
    case 'xor': ?>
    <div class="ct-info">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
        <span>Sifat involusi: <code>A ⊕ B = C</code> dan <code>C ⊕ B = A</code>. Enkripsi dan dekripsi menggunakan kunci yang sama. Untuk dekripsi, paste output Hex dari enkripsi.</span>
    </div>
    <div class="ct-demo-row">
        <a class="ct-demo-link" onclick="fillDemo('x-msg','Kriptografi Web adalah mata kuliah yang menyenangkan!');fillDemo('x-key','KunciPjBL2026');return false;">
            ↺ isi contoh
        </a>
    </div>
    <form method="POST" action="?tool=xor">
        <div class="ct-fg">
            <label class="ct-label" for="x-msg">Pesan (Plaintext untuk enkripsi / Hex untuk dekripsi)</label>
            <textarea class="ct-textarea ct-mono" id="x-msg" name="message" placeholder="Enkripsi: teks biasa | Dekripsi: teks Hex" required><?= htmlspecialchars($message) ?></textarea>
        </div>
        <div class="ct-fg-row">
            <div class="ct-fg">
                <label class="ct-label" for="x-key">Kunci XOR (String bebas)</label>
                <input class="ct-input" type="text" id="x-key" name="key" value="<?= htmlspecialchars($key) ?>" placeholder="Contoh: KunciRahasia123" required>
            </div>
            <div class="ct-fg">
                <label class="ct-label" for="x-act">Aksi</label>
                <select class="ct-select" id="x-act" name="action">
                    <option value="encrypt" <?= $action==='encrypt'?'selected':'' ?>>🔒 Enkripsi (Plain → Hex)</option>
                    <option value="decrypt" <?= $action==='decrypt'?'selected':'' ?>>🔓 Dekripsi (Hex → Plain)</option>
                </select>
            </div>
        </div>
        <button type="submit" class="ct-btn">Proses XOR Cipher</button>
    </form>
    <?php break;

    // ============================================
    // C. SHA-256
    // ============================================
    case 'sha256': ?>
    <div class="ct-info">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
        <span>Fungsi hash <code>satu arah</code> — tidak bisa dibalik. Efek Avalanche: ubah 1 karakter maka seluruh hash berubah total. HMAC-SHA256 lebih aman untuk autentikasi.</span>
    </div>
    <div class="ct-demo-row">
        <a class="ct-demo-link" onclick="fillDemo('h-msg','Aditia Pratama - UTS Kriptografi 2026');fillDemo('h-salt','GaramRahasia');document.getElementById('h-hmac').checked=true;return false;">
            ↺ isi contoh
        </a>
    </div>
    <form method="POST" action="?tool=sha256">
        <div class="ct-fg">
            <label class="ct-label" for="h-msg">Data yang akan di-Hash</label>
            <textarea class="ct-textarea" id="h-msg" name="message" placeholder="Masukkan teks, password, atau dokumen..." required><?= htmlspecialchars($message) ?></textarea>
        </div>
        <div class="ct-fg-row">
            <div class="ct-fg">
                <label class="ct-label" for="h-salt">Salt (Opsional)</label>
                <input class="ct-input" type="text" id="h-salt" name="salt" value="<?= htmlspecialchars($salt) ?>" placeholder="Contoh: s3cur3_salt_2026">
            </div>
            <div class="ct-fg ct-fg-check">
                <input type="checkbox" id="h-hmac" name="use_hmac" value="1" <?= $use_hmac?'checked':'' ?>>
                <label class="ct-label" for="h-hmac">Gunakan HMAC-SHA256 <small style="opacity:.6">(Salt wajib diisi)</small></label>
            </div>
        </div>
        <button type="submit" class="ct-btn">Generate SHA-256 Hash</button>
    </form>
    <?php break;

    // ============================================
    // D. RSA
    // ============================================
    case 'rsa': ?>
    <div class="ct-subnav">
        <button class="ct-snb <?= $rsa_action==='generate'?'active':'' ?>" onclick="showPanel('rsa','generate',this)">1. Generate Keypair</button>
        <button class="ct-snb <?= $rsa_action==='encrypt'?'active':'' ?>"  onclick="showPanel('rsa','encrypt',this)">2. RSA Encrypt</button>
        <button class="ct-snb <?= $rsa_action==='decrypt'?'active':'' ?>"  onclick="showPanel('rsa','decrypt',this)">3. RSA Decrypt</button>
    </div>

    <div id="rsa-generate" style="display:<?= $rsa_action==='generate'?'block':'none' ?>">
        <div class="ct-info">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
            <span>Generate dulu keypair RSA, lalu salin <code>Public Key</code> ke tab Encrypt dan <code>Private Key</code> ke tab Decrypt.</span>
        </div>
        <form method="POST" action="?tool=rsa">
            <input type="hidden" name="rsa_action" value="generate">
            <div class="ct-fg">
                <label class="ct-label">Ukuran Kunci (Key Bits)</label>
                <select class="ct-select" name="key_bits">
                    <option value="1024" <?= $key_bits==='1024'?'selected':'' ?>>1024-bit — Cepat (demo)</option>
                    <option value="2048" <?= $key_bits==='2048'?'selected':'' ?>>2048-bit — Standar ✅ Rekomendasi</option>
                    <option value="4096" <?= $key_bits==='4096'?'selected':'' ?>>4096-bit — Sangat Aman (lambat)</option>
                </select>
            </div>
            <button type="submit" class="ct-btn">Generate RSA Keypair Baru</button>
        </form>
        <?php if ($rsa_action==='generate' && $public_key && $private_key): ?>
        <div style="margin-top:24px">
            <?= keybox('rsa-pub',  'PUBLIC KEY — untuk Enkripsi (boleh dibagikan)', $public_key) ?>
            <?= keybox('rsa-priv', 'PRIVATE KEY — untuk Dekripsi (RAHASIA!)', $private_key) ?>
        </div>
        <?php endif; ?>
    </div>

    <div id="rsa-encrypt" style="display:<?= $rsa_action==='encrypt'?'block':'none' ?>">
        <form method="POST" action="?tool=rsa">
            <input type="hidden" name="rsa_action" value="encrypt">
            <div class="ct-fg">
                <label class="ct-label">Pesan Plaintext</label>
                <textarea class="ct-textarea" name="message" placeholder="Pesan yang ingin dienkripsi..." required><?= htmlspecialchars($message) ?></textarea>
            </div>
            <div class="ct-fg">
                <label class="ct-label">Public Key (Format PEM)</label>
                <textarea class="ct-textarea ct-mono" name="public_key" rows="5" placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----" required><?= htmlspecialchars($public_key) ?></textarea>
            </div>
            <button type="submit" class="ct-btn">Enkripsi dengan RSA</button>
        </form>
    </div>

    <div id="rsa-decrypt" style="display:<?= $rsa_action==='decrypt'?'block':'none' ?>">
        <form method="POST" action="?tool=rsa">
            <input type="hidden" name="rsa_action" value="decrypt">
            <div class="ct-fg">
                <label class="ct-label">Ciphertext (Format Base64)</label>
                <textarea class="ct-textarea ct-mono" name="message" placeholder="Paste ciphertext Base64 hasil enkripsi..." required><?= htmlspecialchars($message) ?></textarea>
            </div>
            <div class="ct-fg">
                <label class="ct-label">Private Key (Format PEM)</label>
                <textarea class="ct-textarea ct-mono" name="private_key" rows="5" placeholder="-----BEGIN RSA PRIVATE KEY-----&#10;...&#10;-----END RSA PRIVATE KEY-----" required><?= htmlspecialchars($private_key) ?></textarea>
            </div>
            <button type="submit" class="ct-btn ct-btn-green">Dekripsi dengan RSA</button>
        </form>
    </div>
    <?php break;

    // ============================================
    // E. DIGITAL SIGNATURE
    // ============================================
    case 'signature': ?>
    <div class="ct-subnav">
        <button class="ct-snb <?= $sig_action==='generate'?'active':'' ?>" onclick="showPanel('sig','generate',this)">1. Generate Keypair</button>
        <button class="ct-snb <?= $sig_action==='sign'?'active':'' ?>"     onclick="showPanel('sig','sign',this)">2. Tanda Tangani</button>
        <button class="ct-snb <?= $sig_action==='verify'?'active':'' ?>"   onclick="showPanel('sig','verify',this)">3. Verifikasi</button>
    </div>

    <div id="sig-generate" style="display:<?= $sig_action==='generate'?'block':'none' ?>">
        <div class="ct-info">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
            <span><code>Private Key</code> digunakan untuk menandatangani. <code>Public Key</code> dibagikan untuk verifikasi.</span>
        </div>
        <form method="POST" action="?tool=signature">
            <input type="hidden" name="sig_action" value="generate">
            <button type="submit" class="ct-btn">Generate RSA Keypair Baru</button>
        </form>
        <?php if ($sig_action==='generate' && $public_key && $private_key): ?>
        <div style="margin-top:24px">
            <?= keybox('sig-pub',  'PUBLIC KEY — Bagikan ke verifikator', $public_key) ?>
            <?= keybox('sig-priv', 'PRIVATE KEY — Gunakan untuk tanda tangan (RAHASIA!)', $private_key) ?>
        </div>
        <?php endif; ?>
    </div>

    <div id="sig-sign" style="display:<?= $sig_action==='sign'?'block':'none' ?>">
        <div class="ct-demo-row">
            <a class="ct-demo-link" onclick="fillDemo('ss-msg','Transfer ke Budi: Rp 5.000.000 — Tanggal: <?= date('d/m/Y') ?>');return false;">
                ↺ isi contoh
            </a>
        </div>
        <form method="POST" action="?tool=signature">
            <input type="hidden" name="sig_action" value="sign">
            <div class="ct-fg">
                <label class="ct-label">Isi Dokumen / Surat / Transaksi</label>
                <textarea class="ct-textarea" id="ss-msg" name="message" placeholder="Contoh: Surat kuasa atau transaksi keuangan..." required><?= htmlspecialchars($message) ?></textarea>
            </div>
            <div class="ct-fg">
                <label class="ct-label">Private Key Anda (Format PEM)</label>
                <textarea class="ct-textarea ct-mono" name="private_key" rows="5" placeholder="-----BEGIN RSA PRIVATE KEY-----&#10;...&#10;-----END RSA PRIVATE KEY-----" required><?= htmlspecialchars($private_key) ?></textarea>
            </div>
            <button type="submit" class="ct-btn">Tanda Tangani Dokumen</button>
        </form>
    </div>

    <div id="sig-verify" style="display:<?= $sig_action==='verify'?'block':'none' ?>">
        <form method="POST" action="?tool=signature">
            <input type="hidden" name="sig_action" value="verify">
            <div class="ct-fg">
                <label class="ct-label">Isi Dokumen yang Diterima</label>
                <textarea class="ct-textarea" name="message" placeholder="Paste isi dokumen asli yang ingin diverifikasi..." required><?= htmlspecialchars($message) ?></textarea>
            </div>
            <div class="ct-fg">
                <label class="ct-label">Signature Digital (Base64)</label>
                <textarea class="ct-textarea ct-mono" name="signature" placeholder="Paste signature Base64 di sini..." required><?= htmlspecialchars($signature_val) ?></textarea>
            </div>
            <div class="ct-fg">
                <label class="ct-label">Public Key Pengirim (Format PEM)</label>
                <textarea class="ct-textarea ct-mono" name="public_key" rows="5" placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----" required><?= htmlspecialchars($public_key) ?></textarea>
            </div>
            <button type="submit" class="ct-btn ct-btn-green">Verifikasi Keaslian Dokumen</button>
        </form>
    </div>
    <?php break;

    endswitch; ?>

    <!-- ===== OUTPUT ===== -->
    <?php if ($output !== null && $_SERVER['REQUEST_METHOD']==='POST'): ?>
    <div class="ct-result" style="margin-top:24px">
        <div class="ct-result-label">
            <span>hasil output</span>
            <span style="font-family:var(--mono);font-size:10px;color:var(--muted)"><?= strlen((string)$output) ?> karakter</span>
        </div>
        <div class="ct-result-text" id="res-out"><?= htmlspecialchars((string)$output) ?></div>
        <button class="ct-copy-btn" onclick="copyEl('res-out')" title="Salin Hasil">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
        </button>
        <div class="ct-copy-tip" id="res-out-tip">Tersalin!</div>
    </div>
    <?php endif; ?>

</main>
</div>

<script>
function copyEl(id) {
    const el  = document.getElementById(id);
    const tip = document.getElementById(id + '-tip');
    const txt = (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') ? el.value : el.innerText;
    navigator.clipboard.writeText(txt).then(() => {
        if (tip) { tip.classList.add('show'); setTimeout(() => tip.classList.remove('show'), 2000); }
    }).catch(() => { el.select && el.select(); document.execCommand('copy'); });
}

function fillDemo(id, val) {
    const el = document.getElementById(id);
    if (el) el.value = val;
}

function showPanel(prefix, mode, btn) {
    document.querySelectorAll('[id^="' + prefix + '-"]').forEach(p => p.style.display = 'none');
    btn.closest('.ct-subnav').querySelectorAll('.ct-snb').forEach(b => b.classList.remove('active'));
    const panel = document.getElementById(prefix + '-' + mode);
    if (panel) panel.style.display = 'block';
    btn.classList.add('active');
}
</script>

<script>
// ===== ETHEREAL SHADOW — Canvas Animation =====
(function() {
    const canvas = document.getElementById('ct-bg-canvas');
    const ctx    = canvas.getContext('2d');
    let W, H;

    const blobs = [
        { x:0.35, y:0.40, rx:0.38, ry:0.30, hue:38,  sat:70, lit:38, alpha:0.22, spd:0.0004  },
        { x:0.60, y:0.55, rx:0.30, ry:0.25, hue:28,  sat:60, lit:30, alpha:0.16, spd:0.0003  },
        { x:0.50, y:0.30, rx:0.45, ry:0.20, hue:48,  sat:55, lit:45, alpha:0.12, spd:0.0005  },
        { x:0.25, y:0.65, rx:0.25, ry:0.28, hue:20,  sat:50, lit:25, alpha:0.10, spd:0.00035 },
        { x:0.75, y:0.35, rx:0.28, ry:0.22, hue:55,  sat:65, lit:42, alpha:0.09, spd:0.00045 },
    ];

    function noise(x, y) {
        const X=Math.floor(x), Y=Math.floor(y), fx=x-X, fy=y-Y;
        const u=fx*fx*(3-2*fx), v=fy*fy*(3-2*fy);
        const r=n=>{let s=Math.sin(n*127.1+n*311.7)*43758.5453;return s-Math.floor(s);};
        return r(X+Y*57)*(1-u)*(1-v)+r(X+1+Y*57)*u*(1-v)+r(X+(Y+1)*57)*(1-u)*v+r(X+1+(Y+1)*57)*u*v;
    }

    function drawBlob(b, ts) {
        const cx = W*(b.x+0.08*Math.sin(ts*b.spd+b.hue));
        const cy = H*(b.y+0.06*Math.cos(ts*b.spd*0.8+b.hue));
        const rx = W*(b.rx+0.04*Math.sin(ts*b.spd*0.6));
        const ry = H*(b.ry+0.04*Math.cos(ts*b.spd*0.5));
        const hue = (b.hue + ts*b.spd*0.4) % 360;
        const rMax = Math.max(rx, ry);
        const grad = ctx.createRadialGradient(cx,cy,0,cx,cy,rMax);
        grad.addColorStop(0,   `hsla(${hue},${b.sat}%,${b.lit}%,${b.alpha})`);
        grad.addColorStop(0.5, `hsla(${hue},${b.sat-10}%,${b.lit-8}%,${b.alpha*0.5})`);
        grad.addColorStop(1,   `hsla(${hue},${b.sat}%,${b.lit}%,0)`);
        ctx.save();
        ctx.translate(cx, cy);
        ctx.scale(rx/rMax, ry/rMax);
        ctx.beginPath();
        const steps=80;
        for(let i=0;i<=steps;i++){
            const a=(i/steps)*Math.PI*2;
            const nv=noise(Math.cos(a)*2+ts*b.spd*0.2, Math.sin(a)*2+ts*b.spd*0.15);
            const warp=0.85+nv*0.3;
            const px=Math.cos(a)*rMax*warp, py=Math.sin(a)*rMax*warp;
            i===0?ctx.moveTo(px,py):ctx.lineTo(px,py);
        }
        ctx.closePath();
        ctx.fillStyle = grad;
        ctx.filter = 'blur(40px)';
        ctx.fill();
        ctx.restore();
    }

    function frame(ts) {
        ctx.clearRect(0,0,W,H);
        ctx.fillStyle='#0d0e0f';
        ctx.fillRect(0,0,W,H);
        ctx.filter='none';
        blobs.forEach(b=>drawBlob(b,ts));
        // grain
        const g=ctx.createImageData(W,H),d=g.data;
        for(let i=0;i<d.length;i+=16){
            const v=(Math.random()*18)|0;
            d[i]=d[i+1]=d[i+2]=v;d[i+3]=7;
        }
        ctx.putImageData(g,0,0);
        requestAnimationFrame(frame);
    }

    function resize(){ W=canvas.width=window.innerWidth; H=canvas.height=window.innerHeight; }
    window.addEventListener('resize', resize);
    resize();
    requestAnimationFrame(frame);
})();
</script>
</body>
</html>