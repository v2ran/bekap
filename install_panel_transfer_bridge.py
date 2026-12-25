#!/usr/bin/env python3
"""Install the PasarGuard GitHub worker behind the existing ma.php panel-transfer menu.

Default mode is a dry-run. Use --install only after --check-only succeeds.
"""
from __future__ import annotations
import argparse
import grp
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

MA = Path('/bot/ma.php')
BUNDLE = Path('/root/pgm-integration')
RUNNER_SOURCE = BUNDLE / 'pasarguard_migration_runner.py'
RAW_URL = 'https://raw.githubusercontent.com/v2ran/bekap/refs/heads/main/pasarguard_migrate.py'
OPT = Path('/opt/pasarguard-migration')
BASE = Path('/var/lib/pasarguard-migration')
SSH_DIR = BASE / 'ssh'
QUEUE = BASE / 'queue'
JOBS = BASE / 'jobs'
WORK = BASE / 'work'
WORKER = OPT / 'pasarguard_migrate.py'
RUNNER = OPT / 'runner.py'
SERVICE = Path('/etc/systemd/system/pasarguard-migration-runner.service')


def fail(message: str) -> None:
    raise SystemExit('[ERROR] ' + message)


def run(argv: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    p = subprocess.run(argv, text=True, capture_output=True)
    if check and p.returncode:
        fail(f"Command failed: {' '.join(argv)}\n{(p.stderr or p.stdout)[-3000:]}")
    return p


def replace_once(src: str, old: str, new: str, label: str) -> str:
    count = src.count(old)
    if count != 1:
        fail(f'Anchor for {label} must occur once; found {count}. No files were changed.')
    return src.replace(old, new, 1)


def patch_worker(source: str) -> str:
    if 'VERSION = "1.0.0"' not in source or 'def main() -> int:' not in source:
        fail('GitHub Worker is not the expected version 1.0.0.')

    old = '''def add_verified_host_key(args: argparse.Namespace) -> None:
    """Trust an SSH host key only after its fingerprint is supplied out-of-band."""
    host = args.host.strip()
    expected = args.fingerprint.strip()
    if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]+=*", expected):
        raise MigrationError("Fingerprint must look like SHA256:... (from ssh-keygen -lf).")
    result = run_local(
        ["ssh-keyscan", "-T", "10", "-t", "ed25519", host],
        timeout=20, capture=True,
    )
    lines = [line for line in (result.stdout or "").splitlines()
             if line and not line.startswith("#")]
    if not lines:
        raise MigrationError(f"No ED25519 host key returned for {host}.")
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tmp:
        tmp.write("\\n".join(lines) + "\\n")
        temp_name = tmp.name
    try:
        fp_result = run_local(["ssh-keygen", "-lf", temp_name], capture=True, timeout=15)
        fingerprints = re.findall(r"SHA256:[A-Za-z0-9+/]+=*", fp_result.stdout or "")
        if expected not in fingerprints:
            raise MigrationError(
                f"Fingerprint mismatch for {host}. Expected {expected}; received {', '.join(fingerprints) or 'none'}."
            )
        known_hosts = Path(args.known_hosts).expanduser().resolve()
        safe_mkdir(known_hosts.parent, 0o700)
        existing = known_hosts.read_text(encoding="utf-8") if known_hosts.exists() else ""
        additions = []
        for line in lines:
            fields = line.split()
            if len(fields) >= 3:
                # Bind the key to the exact host/IP supplied, not a wildcard.
                additions.append(f"{host} {fields[1]} {fields[2]}")
        with known_hosts.open("a", encoding="utf-8") as handle:
            for line in additions:
                if line not in existing:
                    handle.write(line + "\\n")
        os.chmod(known_hosts, 0o600)
        log(f"Verified ED25519 host key saved for {host}.")
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
'''
    new = '''def add_verified_host_key(args: argparse.Namespace) -> None:
    """Pin a host key after matching the out-of-band fingerprint, including custom SSH ports."""
    host = args.host.strip()
    port = int(getattr(args, "port", 22))
    if not 1 <= port <= 65535:
        raise MigrationError("SSH port must be between 1 and 65535.")
    expected = args.fingerprint.strip()
    if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]+=*", expected):
        raise MigrationError("Fingerprint must look like SHA256:... (from ssh-keygen -lf).")
    result = run_local(
        ["ssh-keyscan", "-T", "10", "-t", "ed25519", "-p", str(port), host],
        timeout=20, capture=True,
    )
    lines = [line for line in (result.stdout or "").splitlines()
             if line and not line.startswith("#")]
    if not lines:
        raise MigrationError(f"No ED25519 host key returned for {host}:{port}.")
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tmp:
        tmp.write("\\n".join(lines) + "\\n")
        temp_name = tmp.name
    try:
        fp_result = run_local(["ssh-keygen", "-lf", temp_name], capture=True, timeout=15)
        fingerprints = re.findall(r"SHA256:[A-Za-z0-9+/]+=*", fp_result.stdout or "")
        if expected not in fingerprints:
            raise MigrationError(
                f"Fingerprint mismatch for {host}:{port}. Expected {expected}; received {', '.join(fingerprints) or 'none'}."
            )
        known_hosts = Path(args.known_hosts).expanduser().resolve()
        safe_mkdir(known_hosts.parent, 0o700)
        existing = known_hosts.read_text(encoding="utf-8") if known_hosts.exists() else ""
        host_token = host if port == 22 else f"[{host}]:{port}"
        additions = []
        for line in lines:
            fields = line.split()
            if len(fields) >= 3:
                additions.append(f"{host_token} {fields[1]} {fields[2]}")
        with known_hosts.open("a", encoding="utf-8") as handle:
            for line in additions:
                if line not in existing:
                    handle.write(line + "\\n")
        os.chmod(known_hosts, 0o600)
        log(f"Verified ED25519 host key saved for {host}:{port}.")
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
'''
    source = replace_once(source, old, new, 'Worker host-key pinning function')

    old_class = '''class SSH:
    def __init__(self, host: str, user: str, key: Path, known_hosts: Path):
        self.host = host
        self.user = user
        self.key = key
        self.known_hosts = known_hosts
        if not key.is_file():
            raise MigrationError(f"SSH private key not found: {key}")
        if stat.S_IMODE(key.stat().st_mode) & 0o077:
            raise MigrationError(f"SSH private key permissions must be 0600: {key}")
        if not known_hosts.is_file():
            raise MigrationError(f"Known-hosts file not found: {known_hosts}")
        self.common = [
            "-i", str(key),
            "-o", "BatchMode=yes",
            "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no",
            "-o", "PreferredAuthentications=publickey",
            "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={known_hosts}",
            "-o", "ConnectTimeout=15",
            "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=3",
        ]
        self.target = f"{user}@{host}"
    def run(self, command: str, *, timeout: int = 1800) -> str:
        argv = ["ssh", *self.common, self.target, "bash", "-se"]
        result = run_local(argv, input_text=command, timeout=timeout, capture=True)
        return result.stdout or ""

    def upload(self, local: Path, remote: str, *, timeout: int = 1800) -> None:
        argv = ["scp", *self.common, "-p", str(local), f"{self.target}:{remote}"]
        run_local(argv, timeout=timeout)
    def download(self, remote: str, local: Path, *, timeout: int = 1800) -> None:
        argv = ["scp", *self.common, "-p", f"{self.target}:{remote}", str(local)]
        run_local(argv, timeout=timeout)
'''
    new_class = '''class SSH:
    def __init__(self, host: str, user: str, key: Path, known_hosts: Path, port: int = 22):
        self.host = host
        self.user = user
        self.key = key
        self.known_hosts = known_hosts
        self.port = int(port)
        if not 1 <= self.port <= 65535:
            raise MigrationError("SSH port must be between 1 and 65535.")
        if not key.is_file():
            raise MigrationError(f"SSH private key not found: {key}")
        if stat.S_IMODE(key.stat().st_mode) & 0o077:
            raise MigrationError(f"SSH private key permissions must be 0600: {key}")
        if not known_hosts.is_file():
            raise MigrationError(f"Known-hosts file not found: {known_hosts}")
        self.common = [
            "-i", str(key),
            "-o", "BatchMode=yes",
            "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no",
            "-o", "PreferredAuthentications=publickey",
            "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={known_hosts}",
            "-o", "ConnectTimeout=15",
            "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=3",
        ]
        self.target = f"{user}@{host}"
    def run(self, command: str, *, timeout: int = 1800) -> str:
        argv = ["ssh", "-p", str(self.port), *self.common, self.target, "bash", "-se"]
        result = run_local(argv, input_text=command, timeout=timeout, capture=True)
        return result.stdout or ""

    def upload(self, local: Path, remote: str, *, timeout: int = 1800) -> None:
        argv = ["scp", "-P", str(self.port), *self.common, "-p", str(local), f"{self.target}:{remote}"]
        run_local(argv, timeout=timeout)
    def download(self, remote: str, local: Path, *, timeout: int = 1800) -> None:
        argv = ["scp", "-P", str(self.port), *self.common, "-p", f"{self.target}:{remote}", str(local)]
        run_local(argv, timeout=timeout)
'''
    source = replace_once(source, old_class, new_class, 'Worker SSH client')
    source = replace_once(
        source,
        'source = SSH(args.source, args.user, key, known_hosts)\n    destination = SSH(args.destination, args.user, key, known_hosts)',
        'source = SSH(args.source, args.user, key, known_hosts, args.source_port)\n    destination = SSH(args.destination, args.user, key, known_hosts, args.destination_port)',
        'Worker source/destination SSH construction',
    )
    source = replace_once(
        source,
        'destination = SSH(args.destination, args.user, key, known_hosts)',
        'destination = SSH(args.destination, args.user, key, known_hosts, args.port)',
        'Worker activation SSH construction',
    )
    source = replace_once(
        source,
        'trust.add_argument("--host", required=True)\n    trust.add_argument("--fingerprint", required=True, help="Fingerprint verified from the server console.")',
        'trust.add_argument("--host", required=True)\n    trust.add_argument("--port", type=int, default=22)\n    trust.add_argument("--fingerprint", required=True, help="Fingerprint verified from the server console.")',
        'Worker trust-host parser',
    )
    source = replace_once(
        source,
        'run.add_argument("--destination", required=True, help="Destination server IP or hostname.")\n    run.add_argument("--user", default="root", help="SSH account (v1 requires root).")',
        'run.add_argument("--destination", required=True, help="Destination server IP or hostname.")\n    run.add_argument("--source-port", type=int, default=22)\n    run.add_argument("--destination-port", type=int, default=22)\n    run.add_argument("--user", default="root", help="SSH account (v1 requires root).")',
        'Worker run parser',
    )
    source = replace_once(
        source,
        'activate.add_argument("--destination", required=True)\n    activate.add_argument("--user", default="root")',
        'activate.add_argument("--destination", required=True)\n    activate.add_argument("--port", type=int, default=22)\n    activate.add_argument("--user", default="root")',
        'Worker activate parser',
    )
    return source


def patch_runner(source: str) -> str:
    source = replace_once(
        source,
        "def valid_fingerprint(value: object) -> str:\n",
        '''def valid_port(value: object) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError('Invalid SSH port.')
    if not 1 <= port <= 65535:
        raise ValueError('SSH port must be between 1 and 65535.')
    return port


def valid_fingerprint(value: object) -> str:
''',
        'Runner SSH port validator',
    )
    source = replace_once(
        source,
        "            source_fp = valid_fingerprint(req.get('source_fingerprint'))\n            destination_fp = valid_fingerprint(req.get('destination_fingerprint'))",
        "            source_port = valid_port(req.get('source_port', 22))\n            destination_port = valid_port(req.get('destination_port', 22))\n            if str(req.get('source_user', 'root')) != 'root' or str(req.get('destination_user', 'root')) != 'root':\n                raise ValueError('Worker v1 requires root SSH on both servers.')\n            source_fp = valid_fingerprint(req.get('source_fingerprint'))\n            destination_fp = valid_fingerprint(req.get('destination_fingerprint'))",
        'Runner migration request fields',
    )
    source = replace_once(
        source,
        "                  'trust-host', '--host', source, '--fingerprint', source_fp,",
        "                  'trust-host', '--host', source, '--port', str(source_port), '--fingerprint', source_fp,",
        'Runner source host pinning call',
    )
    source = replace_once(
        source,
        "                  'trust-host', '--host', destination, '--fingerprint', destination_fp,",
        "                  'trust-host', '--host', destination, '--port', str(destination_port), '--fingerprint', destination_fp,",
        'Runner destination host pinning call',
    )
    source = replace_once(
        source,
        "                  'run', '--source', source, '--destination', destination,\n                  '--user', 'root', '--key', str(KEY),",
        "                  'run', '--source', source, '--destination', destination,\n                  '--source-port', str(source_port), '--destination-port', str(destination_port),\n                  '--user', 'root', '--key', str(KEY),",
        'Runner migration Worker call',
    )
    source = replace_once(
        source,
        "            destination = valid_host(req.get('destination'))\n            previous_id = str(req.get('previous_job_id', ''))",
        "            destination = valid_host(req.get('destination'))\n            destination_port = valid_port(req.get('destination_port', 22))\n            previous_id = str(req.get('previous_job_id', ''))",
        'Runner activation request fields',
    )
    source = replace_once(
        source,
        "                  'activate', '--destination', destination, '--user', 'root',\n                  '--key', str(KEY), '--known-hosts', str(KNOWN_HOSTS),",
        "                  'activate', '--destination', destination, '--port', str(destination_port), '--user', 'root',\n                  '--key', str(KEY), '--known-hosts', str(KNOWN_HOSTS),",
        'Runner activation Worker call',
    )
    return source


PHP_HELPERS = r'''// PGM_PANEL_TRANSFER_BRIDGE_V2
function maPanelTransferFingerprint($value) {
    $value = trim((string)$value);
    return preg_match('~^SHA256:[A-Za-z0-9+/]{20,}={0,2}$~D', $value) === 1 ? $value : '';
}
function maPanelTransferQueueFile($request) {
    $dir = '/var/lib/pasarguard-migration/queue';
    if (!is_dir($dir) || !is_writable($dir)) {
        return ['ok' => false, 'error' => 'سرویس مهاجرت نصب یا آماده نیست.'];
    }
    $jobId = (string)($request['job_id'] ?? '');
    if (preg_match('/^[a-f0-9]{12}$/D', $jobId) !== 1) {
        return ['ok' => false, 'error' => 'شناسه درخواست نامعتبر است.'];
    }
    $path = $dir . '/' . $jobId . '.json';
    $tmp = $dir . '/.pending_' . $jobId;
    $json = json_encode($request, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if (!is_string($json) || @file_put_contents($tmp, $json, LOCK_EX) === false) {
        return ['ok' => false, 'error' => 'ساخت درخواست مهاجرت ناموفق بود.'];
    }
    @chmod($tmp, 0640);
    if (!@rename($tmp, $path)) {
        @unlink($tmp);
        return ['ok' => false, 'error' => 'ثبت درخواست در صف مهاجرت ناموفق بود.'];
    }
    return ['ok' => true, 'job_id' => $jobId];
}
function maPanelTransferQueueMigration($chatId) {
    $drafts = getJsonData(DATA_DIR . '/panel_transfer_requests.json');
    $draft = is_array($drafts) ? ($drafts[(string)$chatId] ?? null) : null;
    if (!is_array($draft) || !is_array($draft['old_server'] ?? null) || !is_array($draft['new_server'] ?? null)) {
        return ['ok' => false, 'error' => 'مشخصات دو سرور پیدا نشد؛ انتقال را از ابتدا شروع کنید.'];
    }
    if (($draft['status'] ?? '') !== 'awaiting_confirm') {
        return ['ok' => false, 'error' => 'این درخواست آماده شروع نیست.'];
    }
    $old = $draft['old_server'];
    $new = $draft['new_server'];
    if (($old['username'] ?? '') !== 'root' || ($new['username'] ?? '') !== 'root') {
        return ['ok' => false, 'error' => 'نسخه فعلی Worker فقط اتصال SSH با کاربر root را پشتیبانی می‌کند.'];
    }
    $oldFp = maPanelTransferFingerprint($draft['source_fingerprint'] ?? '');
    $newFp = maPanelTransferFingerprint($draft['destination_fingerprint'] ?? '');
    if ($oldFp === '' || $newFp === '') {
        return ['ok' => false, 'error' => 'Fingerprint هر دو سرور باید معتبر باشد.'];
    }
    if ((string)$old['host'] === (string)$new['host'] && (int)$old['port'] === (int)$new['port']) {
        return ['ok' => false, 'error' => 'مبدأ و مقصد نمی‌توانند یکسان باشند.'];
    }
    $lastJobs = getJsonData(DATA_DIR . '/panel_transfer_last_job.json');
    if (!is_array($lastJobs)) $lastJobs = [];
    $previous = $lastJobs[(string)$chatId] ?? [];
    if (is_array($previous) && !empty($previous['job_id'])) {
        $previousId = (string)$previous['job_id'];
        if (preg_match('/^[a-f0-9]{12}$/D', $previousId) === 1) {
            $previousPath = '/var/lib/pasarguard-migration/jobs/' . $previousId . '.json';
            if (is_file($previousPath) && !is_link($previousPath)) {
                $previousStatus = json_decode((string)@file_get_contents($previousPath), true);
                if (is_array($previousStatus) && in_array(($previousStatus['status'] ?? ''), ['queued', 'running'], true)) {
                    return ['ok' => false, 'error' => 'یک عملیات مهاجرت هنوز در حال اجراست.'];
                }
            }
        }
    }
    $jobId = bin2hex(random_bytes(6));
    $request = [
        'action' => 'migrate',
        'job_id' => $jobId,
        'created_at' => time(),
        'source' => (string)$old['host'],
        'source_port' => (int)$old['port'],
        'source_user' => 'root',
        'destination' => (string)$new['host'],
        'destination_port' => (int)$new['port'],
        'destination_user' => 'root',
        'source_fingerprint' => $oldFp,
        'destination_fingerprint' => $newFp,
    ];
    $queued = maPanelTransferQueueFile($request);
    if (empty($queued['ok'])) return $queued;
    $lastJobs[(string)$chatId] = [
        'job_id' => $jobId,
        'action' => 'migrate',
        'source' => (string)$old['host'],
        'destination' => (string)$new['host'],
        'destination_port' => (int)$new['port'],
        'created_at' => time(),
    ];
    saveJsonData(DATA_DIR . '/panel_transfer_last_job.json', $lastJobs);
    $draft['status'] = 'queued';
    $draft['job_id'] = $jobId;
    $drafts[(string)$chatId] = $draft;
    saveJsonData(DATA_DIR . '/panel_transfer_requests.json', $drafts);
    return ['ok' => true, 'job_id' => $jobId];
}
function maPanelTransferQueueActivation($chatId) {
    $lastJobs = getJsonData(DATA_DIR . '/panel_transfer_last_job.json');
    $last = is_array($lastJobs) ? ($lastJobs[(string)$chatId] ?? null) : null;
    if (!is_array($last) || ($last['action'] ?? '') !== 'migrate') {
        return ['ok' => false, 'error' => 'درخواست انتقال قبلی پیدا نشد.'];
    }
    $previousId = (string)($last['job_id'] ?? '');
    if (preg_match('/^[a-f0-9]{12}$/D', $previousId) !== 1) {
        return ['ok' => false, 'error' => 'شناسه انتقال قبلی نامعتبر است.'];
    }
    $statusPath = '/var/lib/pasarguard-migration/jobs/' . $previousId . '.json';
    if (!is_file($statusPath) || is_link($statusPath)) {
        return ['ok' => false, 'error' => 'گزارش انتقال هنوز آماده نیست.'];
    }
    $status = json_decode((string)@file_get_contents($statusPath), true);
    if (!is_array($status) || ($status['status'] ?? '') !== 'completed' || ($status['destination'] ?? '') !== ($last['destination'] ?? '')) {
        return ['ok' => false, 'error' => 'ابتدا باید انتقال با موفقیت کامل شود.'];
    }
    $jobId = bin2hex(random_bytes(6));
    $request = [
        'action' => 'activate',
        'job_id' => $jobId,
        'created_at' => time(),
        'destination' => (string)$last['destination'],
        'destination_port' => (int)($last['destination_port'] ?? 22),
        'previous_job_id' => $previousId,
    ];
    $queued = maPanelTransferQueueFile($request);
    if (empty($queued['ok'])) return $queued;
    $lastJobs[(string)$chatId] = [
        'job_id' => $jobId,
        'previous_job_id' => $previousId,
        'action' => 'activate',
        'destination' => (string)$last['destination'],
        'destination_port' => (int)($last['destination_port'] ?? 22),
        'created_at' => time(),
    ];
    saveJsonData(DATA_DIR . '/panel_transfer_last_job.json', $lastJobs);
    return ['ok' => true, 'job_id' => $jobId];
}
function maPanelTransferStatusText($chatId) {
    $lastJobs = getJsonData(DATA_DIR . '/panel_transfer_last_job.json');
    $last = is_array($lastJobs) ? ($lastJobs[(string)$chatId] ?? null) : null;
    if (!is_array($last)) return ['text' => 'هنوز عملیات انتقالی ثبت نشده است.', 'completed_migration' => false];
    $id = (string)($last['job_id'] ?? '');
    if (preg_match('/^[a-f0-9]{12}$/D', $id) !== 1) return ['text' => 'شناسه عملیات نامعتبر است.', 'completed_migration' => false];
    $path = '/var/lib/pasarguard-migration/jobs/' . $id . '.json';
    if (!is_file($path) || is_link($path)) return ['text' => 'درخواست در صف اجرا قرار گرفته است. شناسه: <code>' . htmlspecialchars($id, ENT_QUOTES, 'UTF-8') . '</code>', 'completed_migration' => false];
    $data = json_decode((string)@file_get_contents($path), true);
    if (!is_array($data)) return ['text' => 'خواندن وضعیت عملیات ناموفق بود.', 'completed_migration' => false];
    $labels = ['queued' => 'در صف', 'running' => 'در حال اجرا', 'completed' => 'موفق', 'failed' => 'ناموفق'];
    $state = (string)($data['status'] ?? 'queued');
    $msg = "📊 <b>وضعیت انتقال</b>\n\nشناسه: <code>" . htmlspecialchars($id, ENT_QUOTES, 'UTF-8') . "</code>\n";
    $msg .= 'وضعیت: <b>' . htmlspecialchars($labels[$state] ?? $state, ENT_QUOTES, 'UTF-8') . "</b>\n";
    $msg .= htmlspecialchars((string)($data['message'] ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $tail = trim((string)($data['log_tail'] ?? ''));
    if ($tail !== '') $msg .= "\n\n<pre>" . htmlspecialchars(mb_substr($tail, -2500), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</pre>';
    return ['text' => $msg, 'completed_migration' => (($last['action'] ?? '') === 'migrate' && $state === 'completed')];
}
// END PGM_PANEL_TRANSFER_BRIDGE_V2
'''


def patch_php(source: str) -> str:
    if 'PGM_PANEL_TRANSFER_BRIDGE_V2' in source:
        fail('Panel-transfer bridge marker already exists; refusing to patch twice.')
    if 'function maParsePanelTransferServerSpec($input)' not in source:
        fail('Existing panel-transfer parser was not found in ma.php.')
    if "case 'panel_transfer_wait_old':" not in source or "case 'panel_transfer_wait_new':" not in source:
        fail('Existing panel-transfer intake states were not found in ma.php.')
    if "case '🖥 انتقال پنل':" not in source:
        fail('Existing 🖥 انتقال پنل menu handler was not found.')

    # The current Worker v1 deliberately requires root; do not silently accept usernames it cannot use.
    source = replace_once(
        source,
        "          $port === false ||\n          preg_match('/^[A-Za-z0-9_.-]{1,32}$/D', $username) !== 1",
        "          $port === false ||\n          $username !== 'root' ||\n          preg_match('/^[A-Za-z0-9_.-]{1,32}$/D', $username) !== 1",
        'root-only SSH user validation',
    )
    source = replace_once(
        source,
        '// ---------- توابع مدیریت ادمین‌ها ----------',
        PHP_HELPERS + '\n// ---------- توابع مدیریت ادمین‌ها ----------',
        'panel-transfer queue helpers',
    )

    cancel_anchor = "['panel_transfer_wait_old', 'panel_transfer_wait_new']"
    if cancel_anchor in source:
        source = replace_once(
            source, cancel_anchor,
            "['panel_transfer_wait_old', 'panel_transfer_wait_old_fp', 'panel_transfer_wait_new', 'panel_transfer_wait_new_fp']",
            'panel-transfer cancel-state list',
        )
    else:
        fail('Panel-transfer cancel-state list was not found; refusing unsafe partial patch.')

    state_start = '              // MA_PANEL_TRANSFER_INTAKE_V1'
    state_end = "              case 'awaiting_ma_ai_bot_username':"
    if source.count(state_start) != 1 or source.count(state_end) != 1:
        fail('Panel-transfer state-block anchors are not unique.')
    start = source.index(state_start)
    end = source.index(state_end, start)
    states = r'''              // PGM_PANEL_TRANSFER_BRIDGE_V2_STATES
              case 'panel_transfer_wait_old':
                  if (!isAdmin($chatId)) {
                      deleteState($chatId);
                      sendMessage(MAIN_BOT_TOKEN, $chatId, '⛔ دسترسی غیرمجاز است.');
                      exit;
                  }
                  $oldServer = maParsePanelTransferServerSpec($text);
                  if (!is_array($oldServer)) {
                      sendMessage(MAIN_BOT_TOKEN, $chatId,
                          "❌ مشخصات نامعتبر است. نسخه فعلی فقط کاربر root را می‌پذیرد.\nفرمت: <code>IP_OR_DOMAIN|SSH_PORT|root</code>",
                          buildCancelKeyboard());
                      exit;
                  }
                  $drafts = getJsonData(DATA_DIR . '/panel_transfer_requests.json');
                  if (!is_array($drafts)) $drafts = [];
                  $drafts[(string)$chatId] = [
                      'admin_id' => (string)$chatId,
                      'old_server' => $oldServer,
                      'status' => 'waiting_old_fingerprint',
                      'created_at' => time(),
                  ];
                  saveJsonData(DATA_DIR . '/panel_transfer_requests.json', $drafts);
                  setState($chatId, 'panel_transfer_wait_old_fp');
                  sendMessage(MAIN_BOT_TOKEN, $chatId,
                      "✅ مشخصات سرور قدیم ثبت شد.\n\nحالا Fingerprint کلید میزبان سرور قدیم را ارسال کن. روی همان سرور از کنسول اجرا کن:\n<code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code>\n\nفقط مقدار <code>SHA256:...</code> را بفرست.",
                      buildCancelKeyboard());
                  exit;

              case 'panel_transfer_wait_old_fp':
                  if (!isAdmin($chatId)) { deleteState($chatId); sendMessage(MAIN_BOT_TOKEN, $chatId, '⛔ دسترسی غیرمجاز است.'); exit; }
                  $fp = maPanelTransferFingerprint($text);
                  if ($fp === '') {
                      sendMessage(MAIN_BOT_TOKEN, $chatId, '❌ Fingerprint نامعتبر است. فقط مقدار کامل SHA256 را ارسال کن.');
                      exit;
                  }
                  $drafts = getJsonData(DATA_DIR . '/panel_transfer_requests.json');
                  if (!is_array($drafts) || !isset($drafts[(string)$chatId]['old_server'])) {
                      deleteState($chatId); sendMessage(MAIN_BOT_TOKEN, $chatId, '⚠️ اطلاعات سرور قدیم پیدا نشد؛ انتقال را از ابتدا شروع کن.', buildAdminKeyboard()); exit;
                  }
                  $drafts[(string)$chatId]['source_fingerprint'] = $fp;
                  $drafts[(string)$chatId]['status'] = 'waiting_new_server';
                  saveJsonData(DATA_DIR . '/panel_transfer_requests.json', $drafts);
                  setState($chatId, 'panel_transfer_wait_new');
                  sendMessage(MAIN_BOT_TOKEN, $chatId,
                      "✅ Fingerprint سرور قدیم ثبت شد.\n\nحالا مشخصات سرور جدید و خالی را بفرست:\n<code>IP_OR_DOMAIN|SSH_PORT|root</code>\nمثال: <code>198.51.100.20|22|root</code>\n\nکاربر SSH باید root باشد؛ رمز یا کلید خصوصی را ارسال نکن.",
                      buildCancelKeyboard());
                  exit;

              case 'panel_transfer_wait_new':
                  if (!isAdmin($chatId)) {
                      $drafts = getJsonData(DATA_DIR . '/panel_transfer_requests.json');
                      if (is_array($drafts)) { unset($drafts[(string)$chatId]); saveJsonData(DATA_DIR . '/panel_transfer_requests.json', $drafts); }
                      deleteState($chatId); sendMessage(MAIN_BOT_TOKEN, $chatId, '⛔ دسترسی غیرمجاز است.'); exit;
                  }
                  $newServer = maParsePanelTransferServerSpec($text);
                  if (!is_array($newServer)) {
                      sendMessage(MAIN_BOT_TOKEN, $chatId,
                          "❌ مشخصات نامعتبر است. فقط کاربر root پشتیبانی می‌شود.\nفرمت: <code>IP_OR_DOMAIN|SSH_PORT|root</code>",
                          buildCancelKeyboard());
                      exit;
                  }
                  $drafts = getJsonData(DATA_DIR . '/panel_transfer_requests.json');
                  if (!is_array($drafts) || !isset($drafts[(string)$chatId]['old_server'])) {
                      deleteState($chatId); sendMessage(MAIN_BOT_TOKEN, $chatId, '⚠️ اطلاعات سرور قدیم پیدا نشد؛ انتقال را از ابتدا شروع کن.', buildAdminKeyboard()); exit;
                  }
                  $drafts[(string)$chatId]['new_server'] = $newServer;
                  $drafts[(string)$chatId]['status'] = 'waiting_new_fingerprint';
                  $drafts[(string)$chatId]['updated_at'] = time();
                  saveJsonData(DATA_DIR . '/panel_transfer_requests.json', $drafts);
                  setState($chatId, 'panel_transfer_wait_new_fp');
                  sendMessage(MAIN_BOT_TOKEN, $chatId,
                      "✅ مشخصات سرور جدید ثبت شد.\n\nحالا Fingerprint کلید میزبان سرور جدید را ارسال کن. روی همان سرور از کنسول اجرا کن:\n<code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code>\n\nفقط مقدار <code>SHA256:...</code> را بفرست.",
                      buildCancelKeyboard());
                  exit;

              case 'panel_transfer_wait_new_fp':
                  if (!isAdmin($chatId)) { deleteState($chatId); sendMessage(MAIN_BOT_TOKEN, $chatId, '⛔ دسترسی غیرمجاز است.'); exit; }
                  $fp = maPanelTransferFingerprint($text);
                  if ($fp === '') {
                      sendMessage(MAIN_BOT_TOKEN, $chatId, '❌ Fingerprint نامعتبر است. فقط مقدار کامل SHA256 را ارسال کن.');
                      exit;
                  }
                  $drafts = getJsonData(DATA_DIR . '/panel_transfer_requests.json');
                  if (!is_array($drafts) || !isset($drafts[(string)$chatId]['old_server'], $drafts[(string)$chatId]['new_server'], $drafts[(string)$chatId]['source_fingerprint'])) {
                      deleteState($chatId); sendMessage(MAIN_BOT_TOKEN, $chatId, '⚠️ اطلاعات انتقال ناقص است؛ انتقال را از ابتدا شروع کن.', buildAdminKeyboard()); exit;
                  }
                  $drafts[(string)$chatId]['destination_fingerprint'] = $fp;
                  $drafts[(string)$chatId]['status'] = 'awaiting_confirm';
                  $drafts[(string)$chatId]['updated_at'] = time();
                  saveJsonData(DATA_DIR . '/panel_transfer_requests.json', $drafts);
                  deleteState($chatId);
                  $old = $drafts[(string)$chatId]['old_server'];
                  $new = $drafts[(string)$chatId]['new_server'];
                  $oh = htmlspecialchars((string)$old['host'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                  $nh = htmlspecialchars((string)$new['host'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                  sendMessage(MAIN_BOT_TOKEN, $chatId,
                      "✅ <b>اطلاعات انتقال آماده است</b>\n\nمبدأ: <code>{$oh}:" . (int)$old['port'] . "</code>\nمقصد خالی: <code>{$nh}:" . (int)$new['port'] . "</code>\nکاربر SSH: <code>root</code>\n\nبا تأیید، ربات‌ساز از طریق SSH بکاپ می‌گیرد، فایل‌ها و دیتابیس را منتقل می‌کند و روی مقصد Restore انجام می‌دهد. سرور مبدأ خاموش یا ری‌استارت نمی‌شود. مقصد بعد از انتقال در حالت آماده‌باش می‌ماند.\n\nپیش‌نیاز: کلید عمومی ربات‌ساز باید یک‌بار در <code>/root/.ssh/authorized_keys</code> هر دو سرور ثبت شده باشد.",
                      ['inline_keyboard' => [
                          [['text' => '🚀 شروع انتقال', 'callback_data' => 'panel_transfer_start_confirm']],
                          [['text' => '❌ لغو', 'callback_data' => 'panel_transfer_cancel']]
                      ]]);
                  exit;

'''
    source = source[:start] + states + source[end:]

    callbacks = r'''    elseif ($cbData == 'panel_transfer_start_confirm' && $isAdminCb && (string)$cbChatId === (string)ADMIN_CHAT_ID) {
        $queued = maPanelTransferQueueMigration($cbChatId);
        if (empty($queued['ok'])) {
            sendMessage(MAIN_BOT_TOKEN, $cbChatId, '❌ ' . htmlspecialchars((string)$queued['error'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'), buildAdminKeyboard());
        } else {
            sendMessage(MAIN_BOT_TOKEN, $cbChatId,
                "✅ درخواست مهاجرت در صف اجرا قرار گرفت.\nشناسه: <code>" . htmlspecialchars($queued['job_id'], ENT_QUOTES, 'UTF-8') . "</code>\n\nاز این لحظه ربات‌ساز مراحل SSH، بررسی سرورها، بکاپ، انتقال و Restore را انجام می‌دهد. برای پیگیری وضعیت، دکمه زیر را بزن.",
                ['inline_keyboard' => [[['text' => '📊 وضعیت انتقال', 'callback_data' => 'panel_transfer_status']]]]);
        }
    }
    elseif ($cbData == 'panel_transfer_status' && $isAdminCb && (string)$cbChatId === (string)ADMIN_CHAT_ID) {
        $status = maPanelTransferStatusText($cbChatId);
        $keyboard = [['text' => '🔄 بروزرسانی وضعیت', 'callback_data' => 'panel_transfer_status']];
        $inline = [$keyboard];
        if (!empty($status['completed_migration'])) {
            $inline[] = [['text' => '⚡ فعال‌سازی مقصد (بعد از Cutover)', 'callback_data' => 'panel_transfer_activate_confirm']];
        }
        sendMessage(MAIN_BOT_TOKEN, $cbChatId, $status['text'], ['inline_keyboard' => $inline]);
    }
    elseif ($cbData == 'panel_transfer_activate_confirm' && $isAdminCb && (string)$cbChatId === (string)ADMIN_CHAT_ID) {
        sendMessage(MAIN_BOT_TOKEN, $cbChatId,
            "⚠️ <b>تأیید فعال‌سازی مقصد</b>\n\nاین مرحله Nodeها و پنل مقصد را روشن می‌کند. قبل از آن باید Cutover را خودت انجام داده باشی؛ یعنی مطمئن شوی نسخه قدیمی دیگر ربات تلگرام را اجرا نمی‌کند و مسیر دامنه/Webhook را طبق برنامه تغییر داده‌ای.\n\nادامه می‌دهی؟",
            ['inline_keyboard' => [
                [['text' => '✅ بله، مقصد را فعال کن', 'callback_data' => 'panel_transfer_activate_run']],
                [['text' => '❌ انصراف', 'callback_data' => 'panel_transfer_status']]
            ]]);
    }
    elseif ($cbData == 'panel_transfer_activate_run' && $isAdminCb && (string)$cbChatId === (string)ADMIN_CHAT_ID) {
        $queued = maPanelTransferQueueActivation($cbChatId);
        if (empty($queued['ok'])) {
            sendMessage(MAIN_BOT_TOKEN, $cbChatId, '❌ ' . htmlspecialchars((string)$queued['error'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'), buildAdminKeyboard());
        } else {
            sendMessage(MAIN_BOT_TOKEN, $cbChatId,
                "✅ درخواست فعال‌سازی مقصد ثبت شد. شناسه: <code>" . htmlspecialchars($queued['job_id'], ENT_QUOTES, 'UTF-8') . "</code>",
                ['inline_keyboard' => [[['text' => '📊 وضعیت فعال‌سازی', 'callback_data' => 'panel_transfer_status']]]]);
        }
    }
    elseif ($cbData == 'panel_transfer_cancel' && $isAdminCb && (string)$cbChatId === (string)ADMIN_CHAT_ID) {
        $drafts = getJsonData(DATA_DIR . '/panel_transfer_requests.json');
        if (is_array($drafts)) { unset($drafts[(string)$cbChatId]); saveJsonData(DATA_DIR . '/panel_transfer_requests.json', $drafts); }
        deleteState($cbChatId);
        sendMessage(MAIN_BOT_TOKEN, $cbChatId, '❌ درخواست انتقال لغو شد.', buildAdminKeyboard());
    }
'''
    source = replace_once(
        source,
        "    elseif ($cbData == 'wallet_amount_start') {",
        callbacks + "    elseif ($cbData == 'wallet_amount_start') {",
        'panel-transfer callback handlers',
    )
    source = replace_once(
        source,
        'IP_OR_DOMAIN|SSH_PORT|SSH_USERNAME',
        'IP_OR_DOMAIN|SSH_PORT|root',
        'existing panel-transfer initial prompt',
    )
    return source


def download_worker() -> str:
    with tempfile.NamedTemporaryFile(prefix='pgm-worker-', delete=False) as tmp:
        path = Path(tmp.name)
    try:
        run(['curl', '--proto', '=https', '--proto-redir', '=https', '-fsSL', '--retry', '3',
             '--connect-timeout', '10', '--max-time', '120', RAW_URL, '-o', str(path)])
        return path.read_text(encoding='utf-8')
    finally:
        path.unlink(missing_ok=True)


def prepare_php(path: Path) -> tuple[str, str]:
    if not path.is_file():
        fail(f'ma.php not found: {path}')
    original = path.read_text(encoding='utf-8')
    patched = patch_php(original)
    with tempfile.NamedTemporaryFile('w', encoding='utf-8', suffix='.php', dir=str(path.parent), delete=False) as tmp:
        tmp.write(patched)
        temp_path = Path(tmp.name)
    try:
        lint = run(['php', '-l', str(temp_path)], check=False)
        if lint.returncode:
            fail('Patched PHP failed syntax validation:\n' + (lint.stdout + lint.stderr)[-5000:])
        return original, patched
    finally:
        temp_path.unlink(missing_ok=True)


def install(args: argparse.Namespace) -> None:
    if os.geteuid() != 0:
        fail('Run this installer as root.')
    if shutil.which('php') is None or shutil.which('curl') is None or shutil.which('ssh-keygen') is None:
        fail('Required command missing: php, curl, or ssh-keygen.')
    if not RUNNER_SOURCE.is_file():
        fail(f'Runner source missing: {RUNNER_SOURCE}')
    try:
        web_user = pwd.getpwnam(args.web_user)
        web_group = grp.getgrgid(web_user.pw_gid)
    except KeyError:
        fail(f'Web user/group not found: {args.web_user}')

    original_php, patched_php = prepare_php(Path(args.ma).resolve())
    worker_text = patch_worker(download_worker())
    runner_text = patch_runner(RUNNER_SOURCE.read_text(encoding='utf-8'))
    compile(worker_text, str(WORKER), 'exec')
    compile(runner_text, str(RUNNER), 'exec')

    if args.check_only:
        print('[OK] Existing 🖥 انتقال پنل flow detected.')
        print('[OK] PHP bridge patch passed php -l.')
        print('[OK] GitHub Worker 1.0.0 patched for custom SSH ports and compiled.')
        print('[OK] Runner patched for per-host SSH ports and compiled.')
        print('[OK] Check-only: no file, key, service, or database was changed.')
        return

    stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    backup = Path('/root') / f'.fixx_panel_transfer_bridge_{stamp}'
    backup.mkdir(mode=0o700)
    os.chmod(backup, 0o700)
    ma_path = Path(args.ma).resolve()
    shutil.copy2(ma_path, backup / 'ma.php')
    managed_files = (WORKER, RUNNER, SERVICE)
    previous_exists = {path: path.is_file() for path in managed_files}
    previous_service_active = run(['systemctl', 'is-active', 'pasarguard-migration-runner.service'], check=False).stdout.strip() == 'active'
    previous_service_enabled = run(['systemctl', 'is-enabled', 'pasarguard-migration-runner.service'], check=False).stdout.strip() == 'enabled'
    for path in (WORKER, RUNNER, SERVICE, KEY_PATH, PUB_PATH, KNOWN_PATH):
        if path.exists() and path.is_file():
            dest = backup / (path.name + '.previous')
            shutil.copy2(path, dest)
            os.chmod(dest, 0o600)

    try:
        OPT.mkdir(parents=True, exist_ok=True)
        os.chown(OPT, 0, 0); os.chmod(OPT, 0o750)
        BASE.mkdir(parents=True, exist_ok=True)
        os.chown(BASE, 0, 0); os.chmod(BASE, 0o711)
        for p, mode in ((SSH_DIR, 0o711), (WORK, 0o700)):
            p.mkdir(parents=True, exist_ok=True)
            os.chown(p, 0, 0); os.chmod(p, mode)
        for p, mode in ((QUEUE, 0o2770), (JOBS, 0o2750)):
            p.mkdir(parents=True, exist_ok=True)
            os.chown(p, 0, web_user.pw_gid); os.chmod(p, mode)

        if not KEY_PATH.exists():
            run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'pasarguard-bot-migration', '-f', str(KEY_PATH)])
        os.chown(KEY_PATH, 0, 0); os.chmod(KEY_PATH, 0o600)
        if not PUB_PATH.is_file():
            fail('SSH public key missing after key generation.')
        os.chown(PUB_PATH, 0, 0); os.chmod(PUB_PATH, 0o644)
        if not KNOWN_PATH.exists(): KNOWN_PATH.touch(mode=0o600)
        os.chown(KNOWN_PATH, 0, 0); os.chmod(KNOWN_PATH, 0o600)

        WORKER.write_text(worker_text, encoding='utf-8')
        RUNNER.write_text(runner_text, encoding='utf-8')
        for p in (WORKER, RUNNER):
            os.chown(p, 0, 0); os.chmod(p, 0o750)
        run(['/usr/bin/python3', '-m', 'py_compile', str(WORKER), str(RUNNER)])

        service_text = f'''[Unit]
Description=PasarGuard Migration Queue Runner for Bot Builder
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
Environment=PGM_WEB_GROUP={web_group.gr_name}
ExecStart=/usr/bin/python3 {RUNNER}
Restart=always
RestartSec=3
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=read-only
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ReadWritePaths={BASE}

[Install]
WantedBy=multi-user.target
'''
        SERVICE.write_text(service_text, encoding='utf-8')
        os.chown(SERVICE, 0, 0); os.chmod(SERVICE, 0o644)
        run(['systemctl', 'daemon-reload'])
        run(['systemctl', 'enable', '--now', 'pasarguard-migration-runner.service'])
        run(['systemctl', 'restart', 'pasarguard-migration-runner.service'])

        tmp_php = ma_path.with_name(ma_path.name + '.pgm-bridge.tmp')
        tmp_php.write_text(patched_php, encoding='utf-8')
        os.chmod(tmp_php, ma_path.stat().st_mode & 0o777)
        os.replace(tmp_php, ma_path)
        lint = run(['php', '-l', str(ma_path)], check=False)
        if lint.returncode:
            shutil.copy2(backup / 'ma.php', ma_path)
            fail('Post-install PHP lint failed; original ma.php restored.')
        active = run(['systemctl', 'is-active', 'pasarguard-migration-runner.service'], check=False)
        if active.returncode or active.stdout.strip() != 'active':
            shutil.copy2(backup / 'ma.php', ma_path)
            fail('Runner service is not active; original ma.php restored.')
    except Exception:
        # Restore the original PHP and the previous runner/service files on failure.
        try:
            if (backup / 'ma.php').is_file(): shutil.copy2(backup / 'ma.php', ma_path)
        except Exception:
            pass
        for path in managed_files:
            previous = backup / (path.name + '.previous')
            try:
                if previous.is_file():
                    shutil.copy2(previous, path)
                elif not previous_exists[path]:
                    path.unlink(missing_ok=True)
            except Exception:
                pass
        try:
            run(['systemctl', 'daemon-reload'], check=False)
            if previous_exists[SERVICE]:
                if previous_service_active:
                    run(['systemctl', 'restart', 'pasarguard-migration-runner.service'], check=False)
                elif not previous_service_enabled:
                    run(['systemctl', 'disable', '--now', 'pasarguard-migration-runner.service'], check=False)
                else:
                    run(['systemctl', 'stop', 'pasarguard-migration-runner.service'], check=False)
            else:
                run(['systemctl', 'disable', '--now', 'pasarguard-migration-runner.service'], check=False)
        except Exception:
            pass
        raise

    print('[OK] Existing 🖥 انتقال پنل connected to the SSH migration queue.')
    print('[OK] PHP syntax: ' + (lint.stdout.strip() or 'No syntax errors detected.'))
    print('[OK] Runner service: active')
    print(f'[OK] Backup: {backup}')
    print('\n===== PUBLIC SSH KEY =====')
    print(PUB_PATH.read_text(encoding='utf-8').strip())
    print('\nAdd this PUBLIC key line to /root/.ssh/authorized_keys on BOTH source and destination once.')
    print('Do not copy or send the private key.')
    print('The bot will ask for each server SSH host-key fingerprint before queueing migration.')


KEY_PATH = SSH_DIR / 'id_ed25519'
PUB_PATH = SSH_DIR / 'id_ed25519.pub'
KNOWN_PATH = SSH_DIR / 'known_hosts'


def main() -> None:
    parser = argparse.ArgumentParser(description='Connect existing ma.php panel transfer to the PasarGuard SSH migration Worker.')
    parser.add_argument('--ma', default=str(MA))
    parser.add_argument('--web-user', default='www-data')
    parser.add_argument('--check-only', action='store_true', help='Validate all patches without changing files or services (default).')
    parser.add_argument('--install', action='store_true', help='Install Worker/Runner and patch the existing panel-transfer flow.')
    args = parser.parse_args()
    if not args.install:
        args.check_only = True
    if args.install and args.check_only:
        fail('Choose either --check-only or --install, not both.')
    install(args)


if __name__ == '__main__':
    main()
