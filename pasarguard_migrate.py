#!/usr/bin/env python3
"""Safe, key-authenticated PasarGuard host migration worker.

This worker is intended to run on the user's bot/control server. It connects to
an existing source host and an EMPTY destination host over SSH public-key auth,
creates/validates a fresh Pasarguard backup, packages the configured node
instances and Docker image, transfers the artifacts, and restores them.

It deliberately does not accept SSH passwords. Configure key auth once, then
all subsequent SSH/SCP operations run with BatchMode=yes and cannot prompt.

The destination is left in standby by default: the panel container is stopped
immediately after restore, and node systemd services/Compose stacks are not
started. This avoids leaving two full installations active unintentionally.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time
import uuid
from pathlib import Path
from typing import Iterable

VERSION = "1.0.0"
DEFAULT_INSTALLER_URL = (
    "https://github.com/PasarGuard/scripts/raw/main/pasarguard.sh"
)
DEFAULT_REMOTE_ROOT = "/root/pasarguard-migration"
REQUIRED_NODE_PATHS = (
    "opt/node2/docker-compose.yml",
    "opt/node2/.env",
    "opt/pg-node/docker-compose.yml",
    "opt/pg-node/.env",
    "var/lib/node2",
    "var/lib/pg-node",
)
NODE_UNITS = (
    "etc/systemd/system/node2-service.service",
    "etc/systemd/system/pg-node-service.service",
)
CORE_TABLES = (
    "users", "admins", "hosts", "nodes", "inbounds", "groups",
    "settings", "core_configs", "node_stats", "node_usages",
    "user_usage_logs", "wireguard_subnets",
)


class MigrationError(RuntimeError):
    pass


def log(message: str) -> None:
    stamp = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S%z")
    print(f"[{stamp}] {message}", flush=True)


def run_local(
    argv: list[str], *, input_text: str | None = None,
    timeout: int = 180, capture: bool = False,
) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            argv,
            input=input_text,
            text=True,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise MigrationError(f"Required local command not found: {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise MigrationError(f"Command timed out: {shlex.join(argv)}") from exc
    if result.returncode != 0:
        detail = ""
        if capture:
            detail = (result.stderr or result.stdout or "").strip()
        raise MigrationError(
            f"Command failed ({result.returncode}): {shlex.join(argv)}"
            + (f"\n{detail[-4000:]}" if detail else "")
        )
    return result


def require_root_controller() -> None:
    if os.name != "posix":
        raise MigrationError("This worker must run on a Linux/POSIX control host.")
    if os.geteuid() != 0:
        raise MigrationError(
            "Run the worker as root on the bot/control VPS so its SSH key and job files can be protected."
        )


def safe_mkdir(path: Path, mode: int = 0o700) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, mode)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_metrics(output: str) -> dict[str, int]:
    metrics: dict[str, int] = {}
    for line in output.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            if value.strip().isdigit():
                metrics[key.strip()] = int(value.strip())
    return metrics


def generate_key(args: argparse.Namespace) -> None:
    key_dir = Path(args.key_dir).expanduser().resolve()
    safe_mkdir(key_dir, 0o700)
    private_key = key_dir / "id_ed25519"
    public_key = key_dir / "id_ed25519.pub"
    if private_key.exists() or public_key.exists():
        raise MigrationError(f"Key already exists in {key_dir}; refusing to overwrite it.")
    run_local([
        "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
        f"pasarguard-migration-{socket.gethostname()}", "-f", str(private_key),
    ], timeout=30)
    os.chmod(private_key, 0o600)
    os.chmod(public_key, 0o644)
    print("\nPublic key (add this line to root's ~/.ssh/authorized_keys on BOTH servers):")
    print(public_key.read_text(encoding="utf-8").strip())
    print(f"\nPrivate key saved securely at: {private_key}")
    print("Do not send the private key to Telegram or upload it to GitHub.")


def add_verified_host_key(args: argparse.Namespace) -> None:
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
        tmp.write("\n".join(lines) + "\n")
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
                    handle.write(line + "\n")
        os.chmod(known_hosts, 0o600)
        log(f"Verified ED25519 host key saved for {host}.")
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


class SSH:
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


def validate_host(host: str, label: str) -> None:
    if not host or any(c.isspace() for c in host) or host.startswith("-"):
        raise MigrationError(f"Invalid {label} host/IP.")


def source_preflight(source: SSH) -> str:
    log("Checking source host (read-only except for creating the backup/staging files).")
    script = r"""
set -Eeuo pipefail
[[ "$(id -u)" == 0 ]] || { echo 'SSH user must be root.' >&2; exit 21; }
command -v pasarguard >/dev/null || { echo 'pasarguard CLI is missing on source.' >&2; exit 22; }
command -v docker >/dev/null || { echo 'Docker is missing on source.' >&2; exit 23; }
[[ -d /opt/pasarguard && -d /var/lib/pasarguard ]] || { echo 'PasarGuard app/data paths are missing.' >&2; exit 24; }
docker info >/dev/null
pasarguard status
for p in /opt/node2/docker-compose.yml /opt/node2/.env /opt/pg-node/docker-compose.yml /opt/pg-node/.env /var/lib/node2 /var/lib/pg-node; do
  [[ -e "$p" ]] || { echo "Required node path missing: $p" >&2; exit 25; }
done
docker image inspect pasarguard/node:latest >/dev/null || { echo 'pasarguard/node:latest image missing on source.' >&2; exit 26; }
printf 'HOST=%s\n' "$(hostname)"
printf 'ARCH=%s\n' "$(uname -m)"
printf 'FREE_KB=%s\n' "$(df -Pk /opt | awk 'NR==2 {print $4}')"
used_kb="$(du -sk /var/lib/pasarguard /var/lib/node2 /var/lib/pg-node /opt/node2 /opt/pg-node 2>/dev/null | awk '{s+=$1} END {print s+0}')"
printf 'REQUIRED_KB=%s\n' "$used_kb"
printf 'SOURCE_READY=1\n'
"""
    return source.run(script, timeout=180)


def destination_preflight(destination: SSH) -> str:
    log("Checking destination host and ensuring it is safe for --fresh restore.")
    script = r"""
set -Eeuo pipefail
[[ "$(id -u)" == 0 ]] || { echo 'SSH user must be root.' >&2; exit 31; }
[[ "$(uname -m)" == x86_64 ]] || { echo 'Destination architecture must be x86_64 for this migration.' >&2; exit 32; }
free_kb="$(df -Pk / | awk 'NR==2 {print $4}')"
(( free_kb >= 5242880 )) || { echo 'Destination needs at least 5 GiB free space.' >&2; exit 33; }
for d in /opt/pasarguard /var/lib/pasarguard /opt/node2 /opt/pg-node /var/lib/node2 /var/lib/pg-node; do
  if [[ -d "$d" ]]; then
    # An empty /var/lib/pasarguard/tmp is harmless and handled by restore.
    if [[ "$d" == /var/lib/pasarguard && -d "$d/tmp" ]] && [[ -z "$(find "$d/tmp" -mindepth 1 -print -quit)" ]]; then
      other="$(find "$d" -mindepth 1 -maxdepth 1 ! -name tmp -print -quit)"
      [[ -z "$other" ]] || { echo "Destination path is not empty: $d" >&2; exit 34; }
    elif [[ -n "$(find "$d" -mindepth 1 -print -quit)" ]]; then
      echo "Destination path is not empty: $d" >&2; exit 35
    fi
  fi
done
printf 'HOST=%s\n' "$(hostname)"
printf 'ARCH=%s\n' "$(uname -m)"
printf 'FREE_KB=%s\n' "$free_kb"
printf 'DESTINATION_EMPTY=1\n'
"""
    return destination.run(script, timeout=120)


def install_management_cli(destination: SSH, installer_url: str) -> None:
    log("Ensuring the PasarGuard management CLI exists on destination.")
    script = f"""
set -Eeuo pipefail
if ! command -v pasarguard >/dev/null 2>&1; then
  command -v curl >/dev/null || {{ apt-get update -y && apt-get install -y curl; }}
  curl -fsSL {shlex.quote(installer_url)} -o /tmp/pasarguard-migration-installer.sh
  bash /tmp/pasarguard-migration-installer.sh @ install-script
  rm -f /tmp/pasarguard-migration-installer.sh
fi
command -v pasarguard >/dev/null
pasarguard help >/dev/null
"""
    destination.run(script, timeout=600)


def create_source_artifacts(source: SSH, remote_job_dir: str) -> dict[str, str]:
    log("Creating a fresh PasarGuard backup and packaging the two Node instances.")
    script = f"""
set -Eeuo pipefail
umask 077
JOB={shlex.quote(remote_job_dir)}
mkdir -p "$JOB"
chmod 700 "$JOB"
before_backup="$(find /opt/pasarguard/backup -maxdepth 1 -type f -name '*.zip' -printf '%T@ %p\\n' | sort -nr | head -n1 | cut -d' ' -f2-)"
pasarguard backup
backup="$(find /opt/pasarguard/backup -maxdepth 1 -type f -name '*.zip' -printf '%T@ %p\\n' | sort -nr | head -n1 | cut -d' ' -f2-)"
if [[ -z "$backup" || ! -s "$backup" || "$backup" == "$before_backup" ]]; then
  echo 'Could not identify a newly-created PasarGuard ZIP backup.' >&2; exit 41
fi
pasarguard restore "$backup" --check
cp --preserve=mode,timestamps "$backup" "$JOB/panel-backup.zip"

# Preserve both custom Node instances, their data/certificates, compose files,
# systemd units and every executable referenced by those unit files.
docker image inspect pasarguard/node:latest >/dev/null
docker save -o "$JOB/node-image.tar" pasarguard/node:latest
paths=()
add_path() {{
  local p="$1"
  [[ -e "/$p" || -L "/$p" ]] && paths+=("$p")
}}
for p in opt/node2 opt/pg-node var/lib/node2 var/lib/pg-node; do
  [[ -e "/$p" ]] || {{ echo "Missing required node path: /$p" >&2; exit 42; }}
  add_path "$p"
done
for p in etc/systemd/system/node2-service.service etc/systemd/system/pg-node-service.service; do
  [[ -f "/$p" ]] || {{ echo "Missing node systemd unit: /$p" >&2; exit 43; }}
  add_path "$p"
  while IFS= read -r line; do
    [[ "$line" == ExecStart=* ]] || continue
    value="${{line#ExecStart=}}"
    value="${{value#+}}"; value="${{value#-}}"; value="${{value#!}}"
    exe="${{value%% *}}"; exe="${{exe#\\\"}}"; exe="${{exe%\\\"}}"
    if [[ "$exe" == /* ]]; then
      [[ -x "$exe" ]] || {{ echo "Unit executable missing or not executable: $exe" >&2; exit 44; }}
      add_path "${{exe#/}}"
    fi
  done < "/$p"
done
# Include the common node management launchers when present.
for p in usr/local/bin/pg-node usr/local/bin/pg-node-service usr/local/bin/node2-service; do add_path "$p"; done
# Shared helper libraries are archived for reference, but not overlaid on the
# destination's freshly-installed management CLI during extraction.
add_path usr/local/lib/pasarguard-scripts

tar --numeric-owner -czpf "$JOB/node-configs.tar.gz" -C / "${{paths[@]}}"
(cd "$JOB" && sha256sum panel-backup.zip node-configs.tar.gz node-image.tar > SHA256SUMS)
printf 'BACKUP=%s\\n' "$backup"
cat "$JOB/SHA256SUMS"
printf 'ARTIFACT_SIZE=%s\\n' "$(stat -c '%s' "$JOB/panel-backup.zip")"
printf 'ARTIFACT_SIZE=%s\\n' "$(stat -c '%s' "$JOB/node-configs.tar.gz")"
printf 'ARTIFACT_SIZE=%s\\n' "$(stat -c '%s' "$JOB/node-image.tar")"
"""
    output = source.run(script, timeout=3600)
    values: dict[str, str] = {}
    sizes: list[int] = []
    for line in output.splitlines():
        if line.startswith("BACKUP="):
            values["backup"] = line.partition("=")[2].strip()
        elif line.startswith("ARTIFACT_SIZE="):
            value = line.partition("=")[2].strip()
            if value.isdigit():
                sizes.append(int(value))
    if "backup" not in values:
        raise MigrationError("Source did not report the generated backup path.")
    if len(sizes) != 3:
        raise MigrationError("Source did not report the size of all three migration artifacts.")
    values["artifact_sizes"] = sizes
    return values


def verify_local_archive(path: Path, *, compressed: bool) -> set[str]:
    if not path.is_file() or path.stat().st_size == 0:
        raise MigrationError(f"Artifact missing or empty: {path}")
    try:
        mode = "r:gz" if compressed else "r:"
        with tarfile.open(path, mode) as archive:
            names: set[str] = set()
            for member in archive.getmembers():
                name = member.name.removeprefix("./")
                if name.startswith("/") or ".." in Path(name).parts:
                    raise MigrationError(f"Unsafe path in archive {path.name}: {name}")
                names.add(name.rstrip("/"))
            if path.name == "node-configs.tar.gz":
                missing = [item for item in REQUIRED_NODE_PATHS if item not in names]
                if missing:
                    raise MigrationError("Node archive is incomplete; missing: " + ", ".join(missing))
                for unit in NODE_UNITS:
                    if unit not in names:
                        raise MigrationError(f"Node archive is missing required systemd unit: {unit}")
            if path.name == "node-image.tar" and "manifest.json" not in names:
                raise MigrationError("Docker image archive does not contain manifest.json")
            return names
    except tarfile.TarError as exc:
        raise MigrationError(f"Invalid archive {path}: {exc}") from exc


def transfer_artifacts(
    source: SSH, destination: SSH, remote_job_dir: str, local_job_dir: Path,
) -> dict[str, str]:
    safe_mkdir(local_job_dir, 0o700)
    remote_files = {
        "panel-backup.zip": f"{remote_job_dir}/panel-backup.zip",
        "node-configs.tar.gz": f"{remote_job_dir}/node-configs.tar.gz",
        "node-image.tar": f"{remote_job_dir}/node-image.tar",
        "SHA256SUMS": f"{remote_job_dir}/SHA256SUMS",
    }
    log("Downloading source artifacts to the protected control-host staging directory.")
    for name, remote_path in remote_files.items():
        source.download(remote_path, local_job_dir / name)
    node_members = verify_local_archive(local_job_dir / "node-configs.tar.gz", compressed=True)
    verify_local_archive(local_job_dir / "node-image.tar", compressed=False)
    with tarfile.open(local_job_dir / "node-configs.tar.gz", "r:gz") as node_tar:
        for unit in NODE_UNITS:
            try:
                member_file = node_tar.extractfile(unit)
                if member_file is None:
                    raise ValueError("unit file has no content")
                raw = member_file.read().decode("utf-8", errors="replace")
            except Exception as exc:
                raise MigrationError(f"Could not inspect Node unit {unit}: {exc}") from exc
            for line in raw.splitlines():
                if not line.startswith("ExecStart="):
                    continue
                command = line.split("=", 1)[1].strip().lstrip("+-!")
                executable = command.split()[0].strip('"')
                if executable.startswith("/") and executable.lstrip("/") not in node_members:
                    raise MigrationError(
                        f"Node unit {unit} references {executable}, but that executable is not in the archive."
                    )
    # Verify the source-generated checksums locally.
    sums = (local_job_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    expected: dict[str, str] = {}
    for line in sums:
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            expected[Path(parts[1].lstrip("*")).name] = parts[0]
    for name in ("panel-backup.zip", "node-configs.tar.gz", "node-image.tar"):
        if name not in expected:
            raise MigrationError(f"Checksum missing for {name}.")
        digest = sha256_file(local_job_dir / name)
        if digest != expected[name]:
            raise MigrationError(f"SHA-256 mismatch for {name}.")
    log("All downloaded artifact checksums match the source.")

    log("Uploading artifacts to the destination.")
    destination.run(
        f"set -Eeuo pipefail; install -d -m 700 {shlex.quote(remote_job_dir)}",
        timeout=60,
    )
    for name in remote_files:
        destination.upload(local_job_dir / name, f"{remote_job_dir}/{name}")
    destination.run(
        f"set -Eeuo pipefail; cd {shlex.quote(remote_job_dir)}; sha256sum -c SHA256SUMS",
        timeout=120,
    )
    return {"remote_job_dir": remote_job_dir}


def restore_destination(
    destination: SSH, remote_job_dir: str, *, keep_panel_running: bool,
) -> str:
    log("Restoring panel/database on the destination with --fresh.")
    standby_step = ""
    if not keep_panel_running:
        # Restore starts the application stack. Stop the panel immediately after
        # the restore returns so the cloned bot does not remain active by default.
        standby_step = r'''
if docker ps -q --filter 'name=^/pasarguard-pasarguard-1$' | grep -q .; then
  docker stop pasarguard-pasarguard-1 >/dev/null
  echo 'STANDBY_PANEL_STOPPED=1'
fi
'''
    script = f"""
set -Eeuo pipefail
JOB={shlex.quote(remote_job_dir)}
# Remove only the harmless empty temp directory that blocks --fresh.
if [[ -d /var/lib/pasarguard/tmp ]] && [[ -z "$(find /var/lib/pasarguard/tmp -mindepth 1 -print -quit)" ]]; then
  rmdir /var/lib/pasarguard/tmp
fi
pasarguard restore "$JOB/panel-backup.zip" --fresh --yes
{standby_step}
# Import the exact Node image captured from the source, without starting it.
docker load -i "$JOB/node-image.tar"
# Refuse to overwrite any existing Node data/configuration paths.
for d in /opt/node2 /opt/pg-node /var/lib/node2 /var/lib/pg-node; do
  if [[ -e "$d" ]] && [[ -n "$(find "$d" -mindepth 1 -print -quit 2>/dev/null)" ]]; then
    echo "Refusing to overwrite existing Node path: $d" >&2; exit 51
  fi
done
# Extract only Node-specific paths. Shared CLI libraries from the source archive
# are intentionally not overlaid on the destination's freshly-installed CLI.
mapfile -t node_members < <(tar -tzf "$JOB/node-configs.tar.gz" | grep -E '^(opt/node2|opt/pg-node|var/lib/node2|var/lib/pg-node|etc/systemd/system/node2-service[.]service|etc/systemd/system/pg-node-service[.]service|usr/local/bin/)' || true)
(( ${{#node_members[@]}} > 0 )) || {{ echo 'No Node files found in archive.' >&2; exit 53; }}
tar --numeric-owner -xzpf "$JOB/node-configs.tar.gz" -C / "${{node_members[@]}}"
systemctl daemon-reload
for unit in node2-service.service pg-node-service.service; do
  unit_file="/etc/systemd/system/$unit"
  [[ -f "$unit_file" ]] || {{ echo "Node unit missing after extraction: $unit_file" >&2; exit 54; }}
  exe="$(sed -n 's/^ExecStart=//p' "$unit_file" | head -n1 | sed -E 's/^[+!-]+//; s/[[:space:]].*$//; s/^"?([^\"]*)"?$/\1/')"
  [[ -n "$exe" && -x "$exe" ]] || {{ echo "Node service executable missing: $exe" >&2; exit 55; }}
done
# Do not enable/start Node services or Compose stacks before cutover.
for f in /opt/node2/.env /opt/pg-node/.env; do
  [[ -f "$f" ]] && chmod 600 "$f"
done
for f in /var/lib/node2/certs/ssl_key.pem /var/lib/pg-node/certs/ssl_key.pem; do
  [[ -f "$f" ]] && chmod 600 "$f"
done
for f in /opt/node2/docker-compose.yml /opt/pg-node/docker-compose.yml; do
  [[ -s "$f" ]] || {{ echo "Node Compose file missing after extraction: $f" >&2; exit 52; }}
done
docker image inspect pasarguard/node:latest >/dev/null
printf 'NODE_IMAGE_IMPORTED=1\\n'
printf 'NODE_CONFIGS_EXTRACTED=1\\n'
{('printf \'PANEL_STANDBY=0\\n\'' if keep_panel_running else "printf 'PANEL_STANDBY=1\\n'")}
"""
    return destination.run(script, timeout=3600)


def get_counts(host: SSH) -> dict[str, int] | None:
    sql = " UNION ALL ".join(
        f"SELECT '{table}' AS table_name, count(*)::bigint AS rows FROM public.{table}"
        for table in CORE_TABLES
    ) + " ORDER BY table_name;"
    script = f"""
set -Eeuo pipefail
container="$(docker ps --format '{{{{.Names}}}}' | grep -E '^pasarguard-timescaledb-[0-9]+$' | head -n1 || true)"
[[ -n "$container" ]] || exit 0
docker exec "$container" psql -U pasarguard -d pasarguard -At -F '|' -c {shlex.quote(sql)}
"""
    try:
        output = host.run(script, timeout=120)
    except MigrationError:
        return None
    counts: dict[str, int] = {}
    for line in output.splitlines():
        if "|" in line:
            name, value = line.strip().split("|", 1)
            if name in CORE_TABLES and value.isdigit():
                counts[name] = int(value)
    return counts or None


def final_checks(destination: SSH, *, keep_panel_running: bool) -> str:
    log("Running destination health checks.")
    panel_state = "running" if keep_panel_running else "exited"
    script = f"""
set -Eeuo pipefail
docker ps -a --format 'table {{{{.Names}}}}\t{{{{.Image}}}}\t{{{{.Status}}}}'
panel_state="$(docker inspect --format '{{{{.State.Status}}}}' pasarguard-pasarguard-1 2>/dev/null || echo missing)"
[[ "$panel_state" == {shlex.quote(panel_state)} ]] || {{ echo "Unexpected panel state: $panel_state" >&2; exit 60; }}
container="$(docker ps --format '{{{{.Names}}}}' | grep -E '^pasarguard-timescaledb-[0-9]+$' | head -n1 || true)"
[[ -n "$container" ]] || {{ echo 'TimescaleDB container not running.' >&2; exit 61; }}
docker exec "$container" pg_isready -U pasarguard
version="$(docker exec "$container" psql -U pasarguard -d pasarguard -At -c 'SELECT version_num FROM alembic_version LIMIT 1')"
echo "ALEMBIC_REVISION=$version"
for f in /opt/node2/docker-compose.yml /opt/pg-node/docker-compose.yml /opt/node2/.env /opt/pg-node/.env; do
  [[ -s "$f" ]] || {{ echo "Missing Node file: $f" >&2; exit 62; }}
done
for f in /var/lib/node2/certs/ssl_key.pem /var/lib/pg-node/certs/ssl_key.pem; do
  [[ -s "$f" ]] || {{ echo "Missing Node TLS private key file: $f" >&2; exit 63; }}
  mode="$(stat -c '%a' "$f")"
  [[ "$mode" == 600 ]] || {{ echo "Node TLS private key permissions are not 600: $f ($mode)" >&2; exit 64; }}
done
docker image inspect pasarguard/node:latest >/dev/null
echo 'MIGRATION_CHECKS=OK'
"""
    return destination.run(script, timeout=240)


def activate_destination(args: argparse.Namespace) -> None:
    require_root_controller()
    if args.user != "root":
        raise MigrationError("Version 1 requires SSH root for activation.")
    if not args.start_nodes and not args.start_panel:
        raise MigrationError("Specify --start-nodes and/or --start-panel.")
    key = Path(args.key).expanduser().resolve()
    known_hosts = Path(args.known_hosts).expanduser().resolve()
    destination = SSH(args.destination, args.user, key, known_hosts)
    commands = ["set -Eeuo pipefail", "[[ \"$(id -u)\" == 0 ]] || exit 71"]
    if args.start_nodes:
        commands.extend([
            "docker image inspect pasarguard/node:latest >/dev/null",
            "for d in /opt/node2 /opt/pg-node; do [[ -s \"$d/docker-compose.yml\" && -s \"$d/.env\" ]] || { echo \"Node config missing: $d\" >&2; exit 72; }; done",
            "docker compose --project-directory /opt/node2 -f /opt/node2/docker-compose.yml up -d",
            "docker compose --project-directory /opt/pg-node -f /opt/pg-node/docker-compose.yml up -d",
            "systemctl daemon-reload",
            "systemctl enable --now node2-service.service pg-node-service.service",
        ])
    if args.start_panel:
        commands.extend([
            "docker start pasarguard-pasarguard-1 >/dev/null",
            "echo 'PANEL_STARTED=1'",
        ])
    destination.run("\n".join(commands), timeout=900)
    log("Requested destination services have been started. DNS and Telegram webhook were not changed.")


def write_manifest(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def migrate(args: argparse.Namespace) -> None:
    require_root_controller()
    validate_host(args.source, "source")
    validate_host(args.destination, "destination")
    if args.source == args.destination:
        raise MigrationError("Source and destination must be different hosts.")
    if args.user != "root":
        raise MigrationError(
            "Version 1 requires SSH root on both servers; this avoids sudo password prompts and ambiguous privilege escalation."
        )

    key = Path(args.key).expanduser().resolve()
    known_hosts = Path(args.known_hosts).expanduser().resolve()
    source = SSH(args.source, args.user, key, known_hosts)
    destination = SSH(args.destination, args.user, key, known_hosts)

    job_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + uuid.uuid4().hex[:6]
    base_dir = Path(args.work_dir).expanduser().resolve()
    local_job_dir = base_dir / job_id
    remote_job_dir = f"{DEFAULT_REMOTE_ROOT}/{job_id}"
    safe_mkdir(base_dir, 0o700)
    safe_mkdir(local_job_dir, 0o700)

    manifest: dict = {
        "worker_version": VERSION,
        "job_id": job_id,
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "source": args.source,
        "destination": args.destination,
        "ssh_user": args.user,
        "source_backup": None,
        "destination_mode": "active" if args.keep_panel_running else "standby",
        "stages": [],
    }

    def stage(name: str, action):
        log(f"STAGE: {name}")
        result = action()
        manifest["stages"].append({"name": name, "status": "success", "utc": dt.datetime.now(dt.timezone.utc).isoformat()})
        write_manifest(local_job_dir / "migration-manifest.json", manifest)
        return result

    try:
        source_info = stage("source_preflight", lambda: source_preflight(source))
        destination_info = stage("destination_preflight", lambda: destination_preflight(destination))
        source_metrics = parse_metrics(source_info)
        destination_metrics = parse_metrics(destination_info)
        metrics = dict(source_metrics)
        metrics.update(destination_metrics)
        if source_metrics.get("FREE_KB", 0) < 1024 * 1024:
            raise MigrationError("Source has less than 1 GiB free space for backup and temporary packaging.")
        required_kb = metrics.get("REQUIRED_KB", 0)
        available_kb = destination_metrics.get("FREE_KB", 0)
        minimum_kb = max(5 * 1024 * 1024, int(required_kb * 1.35) + 2 * 1024 * 1024)
        if available_kb and available_kb < minimum_kb:
            raise MigrationError(
                f"Destination has {available_kb // 1024} MiB free; approximately {minimum_kb // 1024} MiB is required by the source data estimate."
            )
        stage("install_destination_management_cli", lambda: install_management_cli(destination, args.installer_url))
        source_counts = stage("source_counts_before_backup", lambda: get_counts(source))
        artifact_info = stage("source_backup_and_node_package", lambda: create_source_artifacts(source, remote_job_dir))
        manifest["source_backup"] = artifact_info.get("backup")
        sizes = artifact_info.get("artifact_sizes", [])
        local_required = sum(sizes) + 100 * 1024 * 1024
        local_available = shutil.disk_usage(local_job_dir).free
        if local_available < local_required:
            raise MigrationError(
                f"Control host has {local_available // (1024 * 1024)} MiB free; at least {local_required // (1024 * 1024)} MiB is needed for staging."
            )
        manifest["artifact_sizes_bytes"] = sizes
        stage("transfer_and_checksum_validation", lambda: transfer_artifacts(source, destination, remote_job_dir, local_job_dir))
        restore_output = stage("destination_fresh_restore_and_node_import", lambda: restore_destination(destination, remote_job_dir, keep_panel_running=args.keep_panel_running))
        checks_output = stage("destination_health_checks", lambda: final_checks(destination, keep_panel_running=args.keep_panel_running))
        destination_counts = stage("destination_counts_after_restore", lambda: get_counts(destination))
        manifest["source_counts"] = source_counts
        manifest["destination_counts"] = destination_counts
        if source_counts and destination_counts:
            manifest["count_comparison"] = {
                table: {
                    "source": source_counts.get(table),
                    "destination": destination_counts.get(table),
                    "delta": destination_counts.get(table, 0) - source_counts.get(table, 0),
                }
                for table in CORE_TABLES
            }
        manifest["final_status"] = "completed"
        manifest["restore_output_tail"] = restore_output[-3000:]
        manifest["checks_output_tail"] = checks_output[-3000:]
        write_manifest(local_job_dir / "migration-manifest.json", manifest)
        log("MIGRATION COMPLETED.")
        log(f"Protected local artifacts and report: {local_job_dir}")
        if args.keep_panel_running:
            log("WARNING: destination panel was left running; verify Telegram bot/webhook behavior before using both hosts.")
        else:
            log("Destination is in standby: panel container stopped; Node services/Compose stacks were not started.")
            log("The source host was not stopped, rebooted, or modified beyond backup/staging and SSH authorized-key setup.")
    except Exception as exc:
        manifest["final_status"] = "failed"
        manifest["error"] = f"{type(exc).__name__}: {exc}"
        manifest["failed_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
        try:
            write_manifest(local_job_dir / "migration-manifest.json", manifest)
        except Exception:
            pass
        log(f"MIGRATION FAILED: {exc}")
        log("No automatic rollback was attempted. Source services were not stopped or deleted.")
        log(f"Artifacts/log report, if any: {local_job_dir}")
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Key-authenticated PasarGuard migration worker (no SSH password prompts)."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="Generate a dedicated Ed25519 SSH key pair.")
    keygen.add_argument("--key-dir", required=True, help="Protected directory for the key pair.")
    keygen.set_defaults(func=generate_key)

    trust = sub.add_parser("trust-host", help="Pin an ED25519 SSH host key by verified fingerprint.")
    trust.add_argument("--host", required=True)
    trust.add_argument("--fingerprint", required=True, help="Fingerprint verified from the server console.")
    trust.add_argument("--known-hosts", required=True)
    trust.set_defaults(func=add_verified_host_key)

    run = sub.add_parser("run", help="Perform the migration from source to a clean destination.")
    run.add_argument("--source", required=True, help="Source server IP or hostname.")
    run.add_argument("--destination", required=True, help="Destination server IP or hostname.")
    run.add_argument("--user", default="root", help="SSH account (v1 requires root).")
    run.add_argument("--key", required=True, help="Private key path; never pass a password.")
    run.add_argument("--known-hosts", required=True, help="Pinned known_hosts file.")
    run.add_argument("--work-dir", default="/var/lib/pasarguard-migration/jobs")
    run.add_argument("--installer-url", default=DEFAULT_INSTALLER_URL)
    run.add_argument(
        "--keep-panel-running", action="store_true",
        help="Leave destination panel running after restore (not recommended before cutover).",
    )
    run.set_defaults(func=migrate)

    activate = sub.add_parser("activate", help="Explicitly start destination Node services and/or panel after cutover.")
    activate.add_argument("--destination", required=True)
    activate.add_argument("--user", default="root")
    activate.add_argument("--key", required=True)
    activate.add_argument("--known-hosts", required=True)
    activate.add_argument("--start-nodes", action="store_true", help="Start both Node Compose projects and systemd services.")
    activate.add_argument("--start-panel", action="store_true", help="Start the PasarGuard panel container (may activate Telegram bot).")
    activate.set_defaults(func=activate_destination)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.func(args)
        return 0
    except MigrationError as exc:
        log(f"ERROR: {exc}")
        return 2
    except KeyboardInterrupt:
        log("Interrupted by operator. Source host was not stopped or deleted.")
        return 130
    except Exception as exc:
        log(f"UNEXPECTED ERROR: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
