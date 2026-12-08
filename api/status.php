<?php
/**
 * Deployment self-check and chatbot mode detection (GET).
 * Returns only yes/no flags. It never reveals keys, passwords, paths or server details.
 */
declare(strict_types=1);

require __DIR__ . '/lib.php';

require_method('GET');

$storage = storage_dir();
$transport = strtolower((string) cfg('MAIL_TRANSPORT', 'mail'));

json_response(200, [
    'ok' => true,
    'ai' => (bool) cfg('AI_API_KEY'),
    'mail' => $transport === 'smtp' ? (bool) (cfg('SMTP_HOST') && cfg('SMTP_USER') && cfg('SMTP_PASS')) : ($transport === 'mail'),
    'mailTransport' => in_array($transport, ['smtp', 'mail', 'log'], true) ? $transport : 'mail',
    'storageWritable' => is_dir($storage) && is_writable($storage),
    'crm' => (bool) cfg('CRM_WEBHOOK_URL'),
    'uploads' => true,
]);
