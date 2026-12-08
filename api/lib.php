<?php
/**
 * ERIPME website backend: shared helpers.
 *
 * SECURITY NOTES
 *  - This file must never be served directly (api/.htaccess denies it).
 *  - No secrets live in this file. Secrets are read from an .env file that sits OUTSIDE
 *    public_html (preferred) or, as a fallback, inside /api (protected by .htaccess).
 *  - Nothing here is ever sent to the browser except the JSON the endpoints choose to return.
 */
declare(strict_types=1);

if (isset($_SERVER['SCRIPT_FILENAME']) && basename((string) $_SERVER['SCRIPT_FILENAME']) === 'lib.php') {
    http_response_code(403);
    exit;
}

// Never print PHP errors to visitors; log them instead.
ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);
mb_internal_encoding('UTF-8');
date_default_timezone_set('Africa/Johannesburg');

/* ------------------------------------------------------------------ */
/* Configuration                                                       */
/* ------------------------------------------------------------------ */

/**
 * Folder for private files (settings and stored enquiries). It is resolved from the web server's document
 * root, so it sits ABOVE the web-accessible folder even when the site is installed in a sub-folder
 * such as /sample/eripme/ (a path relative to this file would land inside the web root).
 */
function private_root(): string
{
    $docRoot = isset($_SERVER['DOCUMENT_ROOT']) ? rtrim((string) $_SERVER['DOCUMENT_ROOT'], '/') : '';
    $base = $docRoot !== '' ? dirname($docRoot) : dirname(__DIR__, 2);
    return $base . '/eripme-private';
}

/** Loads KEY=VALUE pairs from the first .env file found. */
function env_values(): array
{
    static $values = null;
    if ($values !== null) {
        return $values;
    }
    $values = [];
    $candidates = array_filter([
        getenv('ERIPME_ENV_FILE') ?: null,
        private_root() . '/.env',                      // sibling of public_html (recommended)
        __DIR__ . '/.env',                             // fallback, denied by api/.htaccess
    ]);
    foreach ($candidates as $file) {
        if (!is_string($file) || !is_file($file) || !is_readable($file)) {
            continue;
        }
        foreach (file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#' || strpos($line, '=') === false) {
                continue;
            }
            [$key, $val] = array_map('trim', explode('=', $line, 2));
            if (strlen($val) >= 2 && (($val[0] === '"' && substr($val, -1) === '"') || ($val[0] === "'" && substr($val, -1) === "'"))) {
                $val = substr($val, 1, -1);
            }
            if ($key !== '' && !isset($values[$key])) {
                $values[$key] = $val;
            }
        }
        break; // first file wins
    }
    return $values;
}

function cfg(string $key, ?string $default = null): ?string
{
    $values = env_values();
    if (isset($values[$key]) && $values[$key] !== '') {
        return $values[$key];
    }
    $fromEnv = getenv($key);
    return ($fromEnv !== false && $fromEnv !== '') ? $fromEnv : $default;
}

/* ------------------------------------------------------------------ */
/* HTTP helpers                                                        */
/* ------------------------------------------------------------------ */

function json_response(int $status, array $data): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function require_method(string $method): void
{
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== $method) {
        header('Allow: ' . $method);
        json_response(405, ['ok' => false, 'message' => 'Method not allowed.']);
    }
}

/** Visitor IP. Proxy headers are only trusted when TRUST_PROXY_HEADERS=1 (e.g. behind Cloudflare). */
function client_ip(): string
{
    if (cfg('TRUST_PROXY_HEADERS') === '1') {
        $forwarded = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '';
        $first = trim(explode(',', (string) $forwarded)[0]);
        if (filter_var($first, FILTER_VALIDATE_IP)) {
            return $first;
        }
    }
    return (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
}

/** Same-origin check for browser POSTs (blocks other websites from posting to the API). */
function require_same_origin(): void
{
    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';
    if ($origin === '') {
        return; // non-browser clients and same-origin form posts may omit it
    }
    $host = parse_url($origin, PHP_URL_HOST);
    $allowed = array_filter(array_map('trim', explode(',', (string) cfg('ALLOWED_ORIGINS', 'eripme.co.za,www.eripme.co.za'))));
    $current = strtolower((string) ($_SERVER['HTTP_HOST'] ?? ''));
    $current = preg_replace('/:\d+$/', '', $current);
    if ($host && (in_array(strtolower($host), $allowed, true) || strtolower($host) === $current)) {
        return;
    }
    json_response(403, ['ok' => false, 'message' => 'Request not allowed from this origin.']);
}

/* ------------------------------------------------------------------ */
/* Storage, logging, rate limiting                                     */
/* ------------------------------------------------------------------ */

/** Private storage directory. Prefer a folder outside public_html. */
function storage_dir(): string
{
    static $dir = null;
    if ($dir !== null) {
        return $dir;
    }
    $configured = cfg('STORAGE_PATH');
    $outside = private_root();
    if ($configured) {
        $dir = rtrim($configured, '/');
    } elseif (is_dir($outside) && is_writable($outside)) {
        $dir = $outside . '/storage';
    } else {
        $dir = __DIR__ . '/storage'; // protected by api/storage/.htaccess
    }
    if (!is_dir($dir)) {
        @mkdir($dir, 0750, true);
    }
    return $dir;
}

function ensure_dir(string $path): bool
{
    return is_dir($path) || @mkdir($path, 0750, true) || is_dir($path);
}

function log_event(string $message): void
{
    $dir = storage_dir() . '/logs';
    if (!ensure_dir($dir)) {
        error_log('[eripme] ' . $message);
        return;
    }
    @file_put_contents($dir . '/app-' . date('Y-m') . '.log', date('c') . ' ' . $message . "\n", FILE_APPEND | LOCK_EX);
}

/**
 * Simple per-IP rate limiter. Returns true if the request is allowed.
 * Stores only a hash of the IP address.
 */
function rate_limit(string $bucket, int $max, int $windowSeconds): bool
{
    $dir = storage_dir() . '/ratelimit';
    if (!ensure_dir($dir)) {
        return true; // fail open rather than block real customers if storage is broken
    }
    $file = $dir . '/' . preg_replace('/[^a-z0-9_-]/i', '', $bucket) . '-' . substr(hash('sha256', client_ip() . cfg('RATE_LIMIT_SALT', 'eripme')), 0, 24) . '.json';
    $fh = @fopen($file, 'c+');
    if (!$fh) {
        return true;
    }
    flock($fh, LOCK_EX);
    $raw = stream_get_contents($fh);
    $hits = json_decode($raw ?: '[]', true);
    $hits = is_array($hits) ? $hits : [];
    $cutoff = time() - $windowSeconds;
    $hits = array_values(array_filter($hits, static fn ($t) => is_int($t) && $t > $cutoff));
    $allowed = count($hits) < $max;
    if ($allowed) {
        $hits[] = time();
    }
    ftruncate($fh, 0);
    rewind($fh);
    fwrite($fh, json_encode($hits));
    flock($fh, LOCK_UN);
    fclose($fh);
    return $allowed;
}

/* ------------------------------------------------------------------ */
/* Input cleaning                                                      */
/* ------------------------------------------------------------------ */

function clean_line(mixed $value, int $max): string
{
    $v = is_string($value) ? $value : '';
    $v = preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $v) ?? '';
    return mb_substr(trim($v), 0, $max);
}

function clean_block(mixed $value, int $max): string
{
    $v = is_string($value) ? $value : '';
    $v = str_replace("\r\n", "\n", $v);
    $v = preg_replace('/[^\P{C}\n\t]+/u', '', $v) ?? '';
    return mb_substr(trim($v), 0, $max);
}

function h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/* ------------------------------------------------------------------ */
/* Email                                                               */
/* ------------------------------------------------------------------ */

function mail_from(): string
{
    $from = cfg('MAIL_FROM', 'info@eripme.co.za') ?? 'info@eripme.co.za';
    return filter_var($from, FILTER_VALIDATE_EMAIL) ? $from : 'info@eripme.co.za';
}

function encode_header(string $text): string
{
    return preg_match('/^[\x20-\x7E]*$/', $text) ? $text : '=?UTF-8?B?' . base64_encode($text) . '?=';
}

/**
 * Sends an email via the configured transport.
 *
 * @param array{to:string,subject:string,text:string,html?:string,replyTo?:string,attachments?:array<int,array{name:string,path:string,mime:string}>} $m
 */
function send_mail(array $m): bool
{
    $transport = strtolower((string) cfg('MAIL_TRANSPORT', 'mail'));
    $from = mail_from();
    $fromName = cfg('MAIL_FROM_NAME', 'ERIPME Website') ?? 'ERIPME Website';
    $to = $m['to'];
    if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
        return false;
    }
    $subject = encode_header(preg_replace('/[\r\n]+/', ' ', $m['subject']) ?? '');
    $boundaryMixed = 'mx_' . bin2hex(random_bytes(8));
    $boundaryAlt = 'alt_' . bin2hex(random_bytes(8));
    $attachments = $m['attachments'] ?? [];
    $messageId = '<' . bin2hex(random_bytes(12)) . '@' . (parse_url('https://' . (cfg('SITE_DOMAIN', 'www.eripme.co.za') ?? ''), PHP_URL_HOST) ?: 'eripme.co.za') . '>';

    $headers = [
        'Date: ' . date('r'),
        'From: ' . encode_header($fromName) . ' <' . $from . '>',
        'To: ' . $to,
        'Subject: ' . $subject,
        'Message-ID: ' . $messageId,
        'MIME-Version: 1.0',
        'X-Mailer: ERIPME-Website',
    ];
    if (!empty($m['replyTo']) && filter_var($m['replyTo'], FILTER_VALIDATE_EMAIL)) {
        $headers[] = 'Reply-To: ' . $m['replyTo'];
    }

    $textPart = "Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" . chunk_split(base64_encode($m['text'])) . "\r\n";
    $body = '';
    if (isset($m['html'])) {
        $alt = "--$boundaryAlt\r\n$textPart"
            . "--$boundaryAlt\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" . chunk_split(base64_encode($m['html'])) . "\r\n"
            . "--$boundaryAlt--\r\n";
        $inner = "Content-Type: multipart/alternative; boundary=\"$boundaryAlt\"\r\n\r\n$alt";
    } else {
        $inner = $textPart;
    }

    if ($attachments) {
        $headers[] = "Content-Type: multipart/mixed; boundary=\"$boundaryMixed\"";
        $body = "--$boundaryMixed\r\n$inner";
        foreach ($attachments as $a) {
            $data = @file_get_contents($a['path']);
            if ($data === false) {
                continue;
            }
            $name = preg_replace('/[^A-Za-z0-9._-]+/', '_', $a['name']) ?: 'attachment';
            $body .= "--$boundaryMixed\r\nContent-Type: {$a['mime']}; name=\"$name\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"$name\"\r\n\r\n" . chunk_split(base64_encode($data)) . "\r\n";
        }
        $body .= "--$boundaryMixed--\r\n";
    } elseif (isset($m['html'])) {
        $headers[] = "Content-Type: multipart/alternative; boundary=\"$boundaryAlt\"";
        $body = $alt;
    } else {
        $headers[] = 'Content-Type: text/plain; charset=UTF-8';
        $headers[] = 'Content-Transfer-Encoding: base64';
        $body = chunk_split(base64_encode($m['text']));
    }

    $raw = implode("\r\n", $headers) . "\r\n\r\n" . $body;

    switch ($transport) {
        case 'smtp':
            return smtp_send($from, $to, $raw);
        case 'log': // testing only: writes the email to storage/outbox instead of sending it
            $dir = storage_dir() . '/outbox';
            return ensure_dir($dir) && @file_put_contents($dir . '/' . date('Ymd-His') . '-' . bin2hex(random_bytes(3)) . '.eml', $raw) !== false;
        default:
            // PHP mail(): headers go in the headers argument; the Subject and To are added by mail() itself.
            $filtered = array_filter($headers, static fn ($h) => stripos($h, 'To:') !== 0 && stripos($h, 'Subject:') !== 0);
            return @mail($to, $subject, $body, implode("\r\n", $filtered), '-f' . $from);
    }
}

/** Minimal SMTP client (SSL/TLS/plain, AUTH LOGIN). Returns true only if the server accepts the message. */
function smtp_send(string $from, string $to, string $rawMessage): bool
{
    $host = cfg('SMTP_HOST');
    if (!$host) {
        log_event('smtp: SMTP_HOST not set');
        return false;
    }
    $port = (int) cfg('SMTP_PORT', '465');
    $secure = strtolower((string) cfg('SMTP_SECURE', $port === 465 ? 'ssl' : 'tls')); // ssl | tls | none
    $user = cfg('SMTP_USER');
    $pass = cfg('SMTP_PASS');
    $remote = ($secure === 'ssl' ? 'ssl://' : 'tcp://') . $host . ':' . $port;

    $ctx = stream_context_create(['ssl' => ['verify_peer' => cfg('SMTP_VERIFY_TLS', '1') !== '0', 'verify_peer_name' => cfg('SMTP_VERIFY_TLS', '1') !== '0']]);
    $fp = @stream_socket_client($remote, $errno, $errstr, 15, STREAM_CLIENT_CONNECT, $ctx);
    if (!$fp) {
        log_event("smtp: connect failed ($errno)");
        return false;
    }
    stream_set_timeout($fp, 20);

    $read = static function () use ($fp): array {
        $code = 0;
        $text = '';
        while (($line = fgets($fp, 1024)) !== false) {
            $text .= $line;
            $code = (int) substr($line, 0, 3);
            if (strlen($line) < 4 || $line[3] !== '-') {
                break;
            }
        }
        return [$code, $text];
    };
    $cmd = static function (string $line, array $okCodes) use ($fp, $read): bool {
        fwrite($fp, $line . "\r\n");
        [$code] = $read();
        return in_array($code, $okCodes, true);
    };

    $fail = static function (string $why) use ($fp): bool {
        log_event('smtp: ' . $why);
        @fwrite($fp, "QUIT\r\n");
        @fclose($fp);
        return false;
    };

    [$code] = $read();
    if ($code !== 220) {
        return $fail('bad greeting');
    }
    $ehloHost = parse_url('https://' . (cfg('SITE_DOMAIN', 'www.eripme.co.za') ?? ''), PHP_URL_HOST) ?: 'eripme.co.za';
    if (!$cmd("EHLO $ehloHost", [250])) {
        return $fail('EHLO rejected');
    }
    if ($secure === 'tls') {
        if (!$cmd('STARTTLS', [220]) || !@stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
            return $fail('STARTTLS failed');
        }
        if (!$cmd("EHLO $ehloHost", [250])) {
            return $fail('EHLO after TLS rejected');
        }
    }
    if ($user && $pass) {
        if (!$cmd('AUTH LOGIN', [334]) || !$cmd(base64_encode($user), [334]) || !$cmd(base64_encode($pass), [235])) {
            return $fail('authentication failed');
        }
    }
    if (!$cmd("MAIL FROM:<$from>", [250]) || !$cmd("RCPT TO:<$to>", [250, 251])) {
        return $fail('sender or recipient rejected');
    }
    if (!$cmd('DATA', [354])) {
        return $fail('DATA rejected');
    }
    // Dot-stuffing so a line starting with "." cannot end the message early.
    $data = preg_replace('/^\./m', '..', $rawMessage) ?? $rawMessage;
    fwrite($fp, $data . "\r\n.\r\n");
    [$code] = $read();
    $ok = $code === 250;
    @fwrite($fp, "QUIT\r\n");
    @fclose($fp);
    if (!$ok) {
        log_event("smtp: message not accepted ($code)");
    }
    return $ok;
}

/* ------------------------------------------------------------------ */
/* CRM / webhook readiness                                             */
/* ------------------------------------------------------------------ */

/** Posts a JSON payload to CRM_WEBHOOK_URL (Zapier, Make, HubSpot workflows, etc.), if configured. */
function post_webhook(array $payload): void
{
    $url = cfg('CRM_WEBHOOK_URL');
    if (!$url || !preg_match('#^https://#i', $url) || !function_exists('curl_init')) {
        return;
    }
    $headers = ['Content-Type: application/json'];
    if ($secret = cfg('CRM_WEBHOOK_SECRET')) {
        $headers[] = 'X-ERIPME-Signature: ' . hash_hmac('sha256', json_encode($payload) ?: '', $secret);
    }
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode($payload, JSON_UNESCAPED_UNICODE),
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 6,
        CURLOPT_CONNECTTIMEOUT => 4,
        CURLOPT_FOLLOWLOCATION => false,
    ]);
    curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    if ($status < 200 || $status >= 300) {
        log_event("webhook: unexpected status $status");
    }
}
