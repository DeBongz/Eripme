<?php
/**
 * ERIPME enquiry endpoint (POST multipart/form-data).
 *
 * Validates the enquiry on the server, stores it (and any attachments) in a private folder,
 * emails the ERIPME team, then emails the customer a confirmation.
 *
 * The response only contains {"ok": true} when the team notification email was accepted by the
 * mail transport, so the website never claims an enquiry was submitted when it was not.
 */
declare(strict_types=1);

require __DIR__ . '/lib.php';

require_method('POST');
require_same_origin();

// If the upload exceeded PHP's post_max_size, PHP discards all fields. Detect that explicitly.
$contentLength = (int) ($_SERVER['CONTENT_LENGTH'] ?? 0);
if ($contentLength > 0 && empty($_POST) && empty($_FILES)) {
    json_response(413, ['ok' => false, 'message' => 'The attached files are too large. Please send smaller files or email them to us.']);
}

if (!rate_limit('enquiry', 6, 3600)) {
    json_response(429, ['ok' => false, 'message' => 'Too many requests from this connection. Please try again later or call us.']);
}

/* ----------------------------- Spam checks ----------------------------- */

// Honeypot: a field real visitors never see.
if (!empty($_POST['company_website']) || !empty($_POST['website'])) {
    json_response(400, ['ok' => false, 'message' => 'We could not submit your request.']);
}
// Bots post instantly. A person needs at least a few seconds to complete the form.
$elapsedMs = filter_var($_POST['elapsed_ms'] ?? null, FILTER_VALIDATE_INT);
if ($elapsedMs === false || $elapsedMs < 2500 || $elapsedMs > 86400000) {
    json_response(400, ['ok' => false, 'message' => 'Please take a moment to complete the form and try again.']);
}

/* ----------------------------- Validation ------------------------------ */

$name = clean_line($_POST['name'] ?? '', 120);
$phone = clean_line($_POST['phone'] ?? '', 30);
$email = clean_line($_POST['email'] ?? '', 200);
$company = clean_line($_POST['company'] ?? '', 120);
$location = clean_line($_POST['location'] ?? '', 160);
$service = clean_line($_POST['service'] ?? '', 120);
$sectorIn = clean_line($_POST['sector'] ?? '', 40);
$sector = in_array($sectorIn, ['Residential', 'Commercial'], true) ? $sectorIn : '';
$preferredDate = clean_line($_POST['preferred_date'] ?? '', 10);
$message = clean_block($_POST['message'] ?? '', 4000);
$consent = ($_POST['consent'] ?? '') === '1';
$source = ($_POST['source'] ?? '') === 'eripme-bot' ? 'Eripme Bot' : 'Website form';

$errors = [];
$nameParts = array_filter(preg_split('/\s+/u', $name) ?: [], static fn ($p) => mb_strlen($p) >= 2);
if (count($nameParts) < 2) {
    $errors['name'] = 'Please enter your name and surname.';
}
if (!preg_match('/^[+()\d\s-]{7,30}$/', $phone) || strlen(preg_replace('/\D/', '', $phone) ?? '') < 7) {
    $errors['phone'] = 'Please enter a valid phone number.';
}
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    $errors['email'] = 'Please enter a valid email address.';
}
if (mb_strlen($location) < 2) {
    $errors['location'] = 'Please tell us where the work is.';
}
if ($service === '') {
    $errors['service'] = 'Please choose the service you need.';
}
if (mb_strlen($message) < 10) {
    $errors['message'] = 'Please tell us a little more (at least 10 characters).';
} elseif (preg_match_all('~https?://|www\.~i', $message) > 3) {
    $errors['message'] = 'Please remove some of the links from your message.';
}
if ($preferredDate !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $preferredDate)) {
    $preferredDate = '';
}
if (!$consent) {
    $errors['consent'] = 'Please confirm that you consent to us using your details to respond.';
}

/* ----------------------------- Attachments ----------------------------- */

const MAX_FILES = 3;
const MAX_FILE_BYTES = 5 * 1024 * 1024;
const MAX_TOTAL_BYTES = 12 * 1024 * 1024;
/** Allowed extensions mapped to the MIME types the file contents may legitimately report. */
const ALLOWED_TYPES = [
    'pdf' => ['application/pdf'],
    'jpg' => ['image/jpeg'],
    'jpeg' => ['image/jpeg'],
    'png' => ['image/png'],
    'doc' => ['application/msword', 'application/vnd.ms-office', 'application/CDFV2', 'application/x-ole-storage'],
    'docx' => ['application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'application/zip', 'application/octet-stream'],
    'xls' => ['application/vnd.ms-excel', 'application/vnd.ms-office', 'application/CDFV2', 'application/x-ole-storage'],
    'xlsx' => ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'application/zip', 'application/octet-stream'],
    'dwg' => ['application/acad', 'application/x-acad', 'image/vnd.dwg', 'application/octet-stream'],
    'dxf' => ['image/vnd.dxf', 'application/dxf', 'text/plain', 'application/octet-stream'],
];

$files = [];
if (!empty($_FILES['attachments']) && is_array($_FILES['attachments']['name'])) {
    $total = 0;
    $count = count($_FILES['attachments']['name']);
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    for ($i = 0; $i < $count; $i++) {
        $err = (int) $_FILES['attachments']['error'][$i];
        if ($err === UPLOAD_ERR_NO_FILE) {
            continue;
        }
        $origName = clean_line(basename((string) $_FILES['attachments']['name'][$i]), 120);
        $tmp = (string) $_FILES['attachments']['tmp_name'][$i];
        $size = (int) $_FILES['attachments']['size'][$i];
        if (count($files) >= MAX_FILES) {
            $errors['attachments'] = 'You can attach up to ' . MAX_FILES . ' files.';
            break;
        }
        if ($err !== UPLOAD_ERR_OK || !is_uploaded_file($tmp)) {
            $errors['attachments'] = ($err === UPLOAD_ERR_INI_SIZE || $err === UPLOAD_ERR_FORM_SIZE)
                ? "\"$origName\" is too large." : "\"$origName\" could not be uploaded.";
            continue;
        }
        $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));
        if (!isset(ALLOWED_TYPES[$ext])) {
            $errors['attachments'] = "\"$origName\" is not an accepted file type.";
            continue;
        }
        if ($size <= 0 || $size > MAX_FILE_BYTES) {
            $errors['attachments'] = "\"$origName\" must be smaller than 5 MB.";
            continue;
        }
        $total += $size;
        if ($total > MAX_TOTAL_BYTES) {
            $errors['attachments'] = 'The attachments are too large in total.';
            break;
        }
        $mime = (string) $finfo->file($tmp);
        $head = (string) file_get_contents($tmp, false, null, 0, 8);
        // Reject executables and scripts regardless of what the extension claims.
        if (!in_array($mime, ALLOWED_TYPES[$ext], true) || str_starts_with($head, 'MZ') || str_starts_with($head, '<?') || str_starts_with($head, '#!')
            || str_starts_with(ltrim($head), '<script') || str_starts_with(ltrim($head), '<html')) {
            $errors['attachments'] = "\"$origName\" does not look like a valid $ext file.";
            continue;
        }
        $files[] = ['name' => $origName, 'tmp' => $tmp, 'ext' => $ext, 'size' => $size, 'mime' => $mime];
    }
}

if ($errors) {
    json_response(422, ['ok' => false, 'message' => 'Please check the highlighted fields.', 'errors' => $errors]);
}

/* ------------------------------- Storage ------------------------------- */

$reference = null;
$base = storage_dir() . '/enquiries/' . date('Y-m');
if (!ensure_dir($base)) {
    log_event('enquiry: storage directory not writable');
    json_response(503, ['ok' => false, 'message' => 'We could not save your request just now.']);
}
for ($attempt = 0; $attempt < 8; $attempt++) {
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    $candidate = 'ERP-';
    for ($k = 0; $k < 6; $k++) {
        $candidate .= $alphabet[random_int(0, strlen($alphabet) - 1)];
    }
    if (@mkdir($base . '/' . $candidate, 0750)) {
        $reference = $candidate;
        break;
    }
}
if ($reference === null) {
    json_response(503, ['ok' => false, 'message' => 'We could not save your request just now.']);
}
$dir = $base . '/' . $reference;

$stored = [];
foreach ($files as $idx => $f) {
    $safe = 'file' . ($idx + 1) . '-' . bin2hex(random_bytes(6)) . '.' . $f['ext']; // random name, never the visitor's
    if (@move_uploaded_file($f['tmp'], $dir . '/' . $safe)) {
        @chmod($dir . '/' . $safe, 0640);
        $stored[] = ['name' => $f['name'], 'path' => $dir . '/' . $safe, 'mime' => $f['mime'], 'size' => $f['size']];
    }
}

$record = [
    'reference' => $reference,
    'receivedAt' => date('c'),
    'source' => $source,
    'name' => $name,
    'phone' => $phone,
    'email' => $email,
    'company' => $company,
    'location' => $location,
    'service' => $service,
    'sector' => $sector,
    'preferredDate' => $preferredDate,
    'message' => $message,
    'consent' => true,
    'consentAt' => date('c'),
    'attachments' => array_map(static fn ($s) => ['name' => $s['name'], 'size' => $s['size']], $stored),
    'ipHash' => substr(hash('sha256', client_ip() . cfg('RATE_LIMIT_SALT', 'eripme')), 0, 16),
];
@file_put_contents($dir . '/enquiry.json', json_encode($record, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), LOCK_EX);
@chmod($dir . '/enquiry.json', 0640);

/* ------------------------------ Email: team ----------------------------- */

$teamTo = cfg('ENQUIRY_TO', 'info@eripme.co.za') ?? 'info@eripme.co.za';
$attachSize = array_sum(array_column($stored, 'size'));
$attachToEmail = $attachSize <= 10 * 1024 * 1024 ? $stored : [];

$lines = [
    "New enquiry $reference ($source)",
    '',
    "Name: $name",
    "Phone: $phone",
    "Email: $email",
    'Company: ' . ($company !== '' ? $company : '-'),
    "Location: $location",
    "Service: $service",
    'Property type: ' . ($sector !== '' ? $sector : '-'),
    'Preferred date: ' . ($preferredDate !== '' ? $preferredDate : 'Flexible'),
    'Attachments: ' . ($stored ? implode(', ', array_column($stored, 'name')) : 'none'),
    '',
    'Message:',
    $message,
    '',
    'Consent to process information given: yes (' . date('c') . ')',
];
$teamText = implode("\n", $lines);
$teamHtml = '<h2 style="font-family:Arial,sans-serif">New enquiry ' . h($reference) . '</h2><table style="font-family:Arial,sans-serif;font-size:14px;border-collapse:collapse">';
foreach ([
    'Source' => $source, 'Name' => $name, 'Phone' => $phone, 'Email' => $email, 'Company' => $company ?: '-',
    'Location' => $location, 'Service' => $service, 'Property type' => $sector ?: '-',
    'Preferred date' => $preferredDate ?: 'Flexible', 'Attachments' => $stored ? implode(', ', array_column($stored, 'name')) : 'none',
] as $label => $value) {
    $teamHtml .= '<tr><td style="padding:4px 14px 4px 0;color:#555"><b>' . h($label) . '</b></td><td style="padding:4px 0">' . h((string) $value) . '</td></tr>';
}
$teamHtml .= '</table><p style="font-family:Arial,sans-serif;font-size:14px;white-space:pre-wrap;border-left:3px solid #be131d;padding-left:12px">' . h($message) . '</p>';

$teamSent = send_mail([
    'to' => $teamTo,
    'subject' => "New enquiry $reference: $service ($name)",
    'text' => $teamText,
    'html' => $teamHtml,
    'replyTo' => $email,
    'attachments' => $attachToEmail,
]);

if (!$teamSent) {
    // Saved on the server, but the team has not been notified: do NOT tell the visitor it was sent.
    log_event("enquiry $reference: stored but team email FAILED");
    json_response(503, ['ok' => false, 'message' => "We couldn't send your request just now."]);
}

/* --------------------------- Email: customer ---------------------------- */

$first = $nameParts ? (string) reset($nameParts) : $name;
$privacyUrl = rtrim((string) cfg('SITE_URL', 'https://www.eripme.co.za'), '/') . '/privacy-policy/';
$phoneDisplay = cfg('COMPANY_PHONE', '087 149 1487');
$whatsappDisplay = cfg('COMPANY_WHATSAPP', '064 522 6707');
$confirmText = implode("\n", [
    "Hi $first,",
    '',
    'Thank you for contacting ERIPME. We have received your enquiry and a member of our team will be in touch to discuss it.',
    '',
    "Reference: $reference",
    "Service: $service",
    "Location: $location",
    'Preferred date: ' . ($preferredDate !== '' ? $preferredDate : 'Flexible'),
    '',
    'Your message:',
    $message,
    '',
    "If anything is urgent, call us on $phoneDisplay or WhatsApp $whatsappDisplay.",
    '',
    'Kind regards,',
    'ERIPME',
    "$teamTo | www.eripme.co.za",
    '',
    'You are receiving this because you submitted an enquiry on www.eripme.co.za. See our Privacy Policy at ' . $privacyUrl,
]);
$confirmHtml = '<div style="font-family:Arial,sans-serif;font-size:15px;color:#222;max-width:560px">'
    . '<h2 style="color:#be131d;margin:0 0 12px">We have received your enquiry</h2>'
    . '<p>Hi ' . h($first) . ',</p><p>Thank you for contacting ERIPME. A member of our team will be in touch to discuss your enquiry.</p>'
    . '<table style="font-size:14px;border-collapse:collapse"><tr><td style="padding:3px 12px 3px 0;color:#555"><b>Reference</b></td><td>' . h($reference) . '</td></tr>'
    . '<tr><td style="padding:3px 12px 3px 0;color:#555"><b>Service</b></td><td>' . h($service) . '</td></tr>'
    . '<tr><td style="padding:3px 12px 3px 0;color:#555"><b>Location</b></td><td>' . h($location) . '</td></tr></table>'
    . '<p style="white-space:pre-wrap;border-left:3px solid #be131d;padding-left:12px">' . h($message) . '</p>'
    . '<p>If anything is urgent, call <b>' . h((string) $phoneDisplay) . '</b> or WhatsApp <b>' . h((string) $whatsappDisplay) . '</b>.</p>'
    . '<p>Kind regards,<br>ERIPME<br>' . h($teamTo) . ' | www.eripme.co.za</p>'
    . '<p style="font-size:12px;color:#777">You are receiving this because you submitted an enquiry on www.eripme.co.za. '
    . '<a href="' . h($privacyUrl) . '">Privacy Policy</a></p></div>';

$confirmationSent = send_mail([
    'to' => $email,
    'subject' => "We've received your enquiry ($reference)",
    'text' => $confirmText,
    'html' => $confirmHtml,
    'replyTo' => $teamTo,
]);
if (!$confirmationSent) {
    log_event("enquiry $reference: customer confirmation email failed");
}

/* ------------------------------ CRM webhook ----------------------------- */

post_webhook([
    'event' => 'enquiry.created',
    'reference' => $reference,
    'receivedAt' => $record['receivedAt'],
    'source' => $source,
    'contact' => ['name' => $name, 'email' => $email, 'phone' => $phone, 'company' => $company],
    'project' => ['service' => $service, 'sector' => $sector, 'location' => $location, 'preferredDate' => $preferredDate, 'message' => $message],
    'attachments' => count($stored),
    'consent' => true,
]);

json_response(200, ['ok' => true, 'reference' => $reference, 'confirmationSent' => $confirmationSent]);
