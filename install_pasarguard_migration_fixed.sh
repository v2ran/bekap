#!/usr/bin/env bash
# Interactive PasarGuard migration launcher.
# Run as root on the NEW, clean destination server.
# The upstream worker performs a key-authenticated migration and leaves the
# destination in standby by default. This script does not store SSH passwords.

set -Eeuo pipefail
umask 077

WORKER_URL="https://raw.githubusercontent.com/v2ran/bekap/refs/heads/main/pasarguard_migrate.py"
EXPECTED_WORKER_VERSION="1.0.0"
DESTINATION_HOST="127.0.0.1"
SSH_PORT="22" # Worker v1.0.0 only supports the default SSH port.
BASE_DIR="/var/lib/pasarguard-migration/manual"
SSH_DIR="$BASE_DIR/ssh"
KEY_FILE="$SSH_DIR/id_ed25519"
KNOWN_HOSTS="$SSH_DIR/known_hosts"
WORK_DIR="$BASE_DIR/jobs"
WORKER="$BASE_DIR/pasarguard_migrate.py"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'

say()  { printf "${BLUE}[*]${NC} %s\n" "$*"; }
ok()   { printf "${GREEN}[OK]${NC} %s\n" "$*"; }
warn() { printf "${YELLOW}[!]${NC} %s\n" "$*"; }
die()  { printf "${RED}[ERROR]${NC} %s\n" "$*" >&2; exit 1; }

trap 'rc=$?; if [[ $rc -ne 0 ]]; then printf "\n${RED}[FAILED]${NC} Installer stopped (exit %s). No automatic rollback was attempted.\n" "$rc" >&2; fi' EXIT

[[ "$(id -u)" -eq 0 ]] || die "این اسکریپت باید با دسترسی root روی سرور جدید اجرا شود."
[[ -r /etc/os-release ]] || die "تشخیص سیستم‌عامل ممکن نیست."
. /etc/os-release
case "${ID:-}" in
  ubuntu|debian) ;;
  *) die "این نسخه برای Ubuntu/Debian آماده شده است؛ سیستم فعلی: ${PRETTY_NAME:-unknown}" ;;
esac

printf '\n============================================================\n'
printf '     PasarGuard - Interactive Server Migration\n'
printf '     اجرا روی سرور جدید (مقصد)\n'
printf '============================================================\n\n'
warn "مقصد باید سرور تازه و خالی باشد. اگر روی این سرور پنل یا اطلاعات مهمی نصب است، ادامه نده."
warn "انتقال در پایان مقصد را در حالت آماده‌باش می‌گذارد؛ پنل و نودهای مقصد خودکار فعال نمی‌شوند."
warn "نسخه Worker فقط SSH پورت 22 را پشتیبانی می‌کند."
printf '\n'
read -r -p "برای ادامه عبارت DESTINATION-IS-NEW را وارد کن: " ACK
[[ "$ACK" == "DESTINATION-IS-NEW" ]] || die "تأیید نشد؛ عملیات لغو شد."

read -r -p "IP یا دامنه سرور قدیمی (مبدأ): " SOURCE_HOST
[[ -n "$SOURCE_HOST" ]] || die "آدرس سرور قدیمی خالی است."
[[ "$SOURCE_HOST" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || die "فقط IPv4 یا نام دامنه وارد کن؛ IPv6 در این نسخه پشتیبانی نمی‌شود."
[[ "$SOURCE_HOST" != "127.0.0.1" && "$SOURCE_HOST" != "localhost" ]] || die "آدرس مبدأ نمی‌تواند localhost باشد."
read -r -p "پورت SSH سرور قدیمی [22]: " SOURCE_PORT
SOURCE_PORT="${SOURCE_PORT:-22}"
[[ "$SOURCE_PORT" == "22" ]] || die "Worker فعلی فقط پورت SSH شماره 22 را پشتیبانی می‌کند. پورت واردشده: $SOURCE_PORT"

say "نصب پیش‌نیازهای اتصال روی سرور جدید..."
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends curl ca-certificates python3 openssh-client openssh-server
command -v ssh >/dev/null || die "فرمان ssh نصب نشد."
command -v scp >/dev/null || die "فرمان scp نصب نشد."
command -v ssh-keygen >/dev/null || die "فرمان ssh-keygen نصب نشد."
command -v ssh-keyscan >/dev/null || die "فرمان ssh-keyscan نصب نشد."
command -v sshd >/dev/null || die "سرویس sshd نصب نشد."

say "آماده‌سازی SSH محلی سرور جدید..."
ssh-keygen -A
if systemctl list-unit-files 2>/dev/null | grep -q '^ssh\.service'; then
  systemctl enable --now ssh
elif systemctl list-unit-files 2>/dev/null | grep -q '^sshd\.service'; then
  systemctl enable --now sshd
else
  service ssh start 2>/dev/null || service sshd start 2>/dev/null || die "راه‌اندازی سرویس SSH ناموفق بود."
fi

SSHD_EFFECTIVE="$(sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null || true)"
ROOT_LOGIN="$(awk '$1=="permitrootlogin" {print $2; exit}' <<<"$SSHD_EFFECTIVE")"
PUBKEY_AUTH="$(awk '$1=="pubkeyauthentication" {print $2; exit}' <<<"$SSHD_EFFECTIVE")"
if ! awk '$1=="port" && $2=="22" {found=1} END {exit !found}' <<<"$SSHD_EFFECTIVE"; then
  die "SSH سرور جدید روی پورت 22 گوش نمی‌دهد؛ Worker فعلی فقط پورت 22 را پشتیبانی می‌کند."
fi
case "$ROOT_LOGIN" in
  yes|prohibit-password|without-password) ;;
  *) die "SSH روی سرور جدید اجازه ورود کلیدمحور root را نمی‌دهد (PermitRootLogin=${ROOT_LOGIN:-نامشخص}). تنظیم SSH را دستی بررسی کن؛ اسکریپت تنظیمات امنیتی SSH را خودکار تغییر نمی‌دهد." ;;
esac
[[ "$PUBKEY_AUTH" == "yes" ]] || die "PubkeyAuthentication روی سرور جدید فعال نیست؛ تنظیم SSH را دستی بررسی کن."

mkdir -p "$SSH_DIR" "$WORK_DIR"
chmod 700 "$BASE_DIR" "$SSH_DIR" "$WORK_DIR"

say "دریافت Worker رسمی مهاجرت..."
curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 10 --max-time 120 "$WORKER_URL" -o "$WORKER"
chmod 700 "$WORKER"
WORKER_VERSION="$(python3 "$WORKER" --version 2>&1 | awk '{print $NF}')"
[[ "$WORKER_VERSION" == "$EXPECTED_WORKER_VERSION" ]] || die "نسخه Worker مورد انتظار $EXPECTED_WORKER_VERSION است؛ نسخه دریافتی: ${WORKER_VERSION:-نامشخص}. فایل اجرا نشد."
python3 -m py_compile "$WORKER"
ok "Worker نسخه $WORKER_VERSION دریافت و از نظر نحوی بررسی شد."

if [[ -e "$KEY_FILE" || -e "$KEY_FILE.pub" ]]; then
  if [[ -s "$KEY_FILE" && -s "$KEY_FILE.pub" ]]; then
    say "استفاده مجدد از کلید SSH ساخته‌شده قبلی..."
  else
    die "فقط بخشی از جفت‌کلید قبلی موجود است؛ برای جلوگیری از خراب شدن اتصال، ادامه داده نمی‌شود."
  fi
else
  python3 "$WORKER" keygen --key-dir "$SSH_DIR"
fi
[[ -s "$KEY_FILE" && -s "$KEY_FILE.pub" ]] || die "ساخت کلید SSH ناموفق بود."
chmod 600 "$KEY_FILE"
chmod 644 "$KEY_FILE.pub"
: > "$KNOWN_HOSTS"
chmod 600 "$KNOWN_HOSTS"

# Pin only the exact SSH host key whose fingerprint was independently checked.
# This avoids trusting every key returned by ssh-keyscan if a host presents more than one.
pin_host_key() {
  local host="$1" expected="$2" scan_file key_file line host_field key_type key_data actual found=0
  [[ "$expected" =~ ^SHA256:[A-Za-z0-9+/]+=*$ ]] || die "قالب اثرانگشت SSH نامعتبر است."
  scan_file="$(mktemp)"
  key_file="$(mktemp)"
  if ! ssh-keyscan -T 10 -t ed25519 "$host" >"$scan_file" 2>/dev/null; then
    rm -f "$scan_file" "$key_file"
    die "دریافت کلید میزبان SSH ناموفق بود: $host"
  fi
  while IFS= read -r line; do
    [[ -n "$line" && "$line" != \#* ]] || continue
    read -r host_field key_type key_data _ <<<"$line"
    [[ -n "${host_field:-}" && -n "${key_type:-}" && -n "${key_data:-}" ]] || continue
    printf '%s %s\n' "$key_type" "$key_data" >"$key_file"
    actual="$(ssh-keygen -lf "$key_file" 2>/dev/null | awk '{print $2}')"
    if [[ "$actual" == "$expected" ]]; then
      printf '%s %s %s\n' "$host_field" "$key_type" "$key_data" >>"$KNOWN_HOSTS"
      found=1
    fi
  done <"$scan_file"
  rm -f "$scan_file" "$key_file"
  [[ "$found" -eq 1 ]] || die "اثر انگشت ارائه‌شده با کلید SSH دریافتی از $host مطابقت ندارد."
  chmod 600 "$KNOWN_HOSTS"
  ok "کلید میزبان $host با اثرانگشت تأییدشده ثبت شد."
}

# Add the generated public key to the destination's own root authorized_keys,
# so the upstream worker can address the destination via SSH on loopback.
mkdir -p /root/.ssh
chmod 700 /root/.ssh
LOCAL_AUTH_KEYS="/root/.ssh/authorized_keys"
touch "$LOCAL_AUTH_KEYS"
chmod 600 "$LOCAL_AUTH_KEYS"
PUB_LINE="$(cat "$KEY_FILE.pub")"
grep -qxF "$PUB_LINE" "$LOCAL_AUTH_KEYS" || printf '%s\n' "$PUB_LINE" >> "$LOCAL_AUTH_KEYS"

say "تأیید اثرانگشت SSH مقصد محلی..."
LOCAL_FP="$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | awk '{print $2}')"
[[ "$LOCAL_FP" == SHA256:* ]] || die "اثر انگشت کلید میزبان محلی پیدا نشد."
pin_host_key "$DESTINATION_HOST" "$LOCAL_FP"

printf '\n------------------------------------------------------------\n'
printf 'اکنون اثرانگشت SSH سرور قدیمی را از کنسول همان سرور دریافت کن.\n'
printf 'روی سرور قدیمی این دستور را اجرا کن:\n\n'
printf '  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub\n\n'
printf 'خروجی معمولاً با SHA256: شروع می‌شود. همان مقدار را اینجا وارد کن.\n'
printf '%s\n\n' '------------------------------------------------------------'
read -r -p "اثر انگشت SHA256 سرور قدیمی: " SOURCE_FP
[[ "$SOURCE_FP" == SHA256:* ]] || die "قالب اثرانگشت صحیح نیست."
pin_host_key "$SOURCE_HOST" "$SOURCE_FP"

printf '\nکلید عمومی زیر باید در فایل /root/.ssh/authorized_keys سرور قدیمی ثبت شود.\n'
printf 'اسکریپت ابتدا تلاش می‌کند با ssh-copy-id و رمز SSH، آن را اضافه کند.\n'
printf 'رمز فقط در پنجره SSH پرسیده می‌شود و در فایل ذخیره نخواهد شد.\n\n'
if ssh-copy-id -i "$KEY_FILE.pub" -o "UserKnownHostsFile=$KNOWN_HOSTS" -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -p "$SSH_PORT" "root@$SOURCE_HOST"; then
  ok "کلید عمومی روی سرور قدیمی ثبت شد."
else
  warn "ثبت خودکار کلید ممکن نشد؛ ممکن است ورود root با رمز غیرفعال باشد."
  printf '\nاین خط کلید عمومی است؛ فقط همین کلید عمومی را روی سرور قدیمی ثبت کن:\n\n'
  printf '%s\n\n' "$PUB_LINE"
  printf 'این دستورهای آماده را روی سرور قدیمی اجرا کن:\n'
  printf "  install -d -m 700 /root/.ssh\n"
  printf "  touch /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys\n"
  printf "  grep -qxF %q /root/.ssh/authorized_keys || printf '%%s\\n' %q >> /root/.ssh/authorized_keys\n\n" "$PUB_LINE" "$PUB_LINE"
  read -r -p "پس از ثبت کلید روی سرور قدیمی، Enter بزن: " _
fi

SSH_OPTS=(-i "$KEY_FILE" -o BatchMode=yes -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o PreferredAuthentications=publickey -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$KNOWN_HOSTS" -o ConnectTimeout=15 -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -p "$SSH_PORT")
say "آزمایش اتصال کلیدمحور به سرور قدیمی..."
ssh "${SSH_OPTS[@]}" "root@$SOURCE_HOST" 'id -u' | grep -qx '0' || die "اتصال root به سرور قدیمی با کلید SSH تأیید نشد."
ok "اتصال امن به سرور قدیمی برقرار است."

say "آزمایش اتصال SSH محلی به سرور جدید..."
ssh "${SSH_OPTS[@]}" "root@$DESTINATION_HOST" 'id -u' | grep -qx '0' || die "اتصال SSH محلی به مقصد برقرار نشد."
ok "اتصال SSH مقصد محلی برقرار است."

printf '\n============================================================\n'
printf 'خلاصه عملیات\n'
printf 'مبدأ قدیمی : %s:22\n' "$SOURCE_HOST"
printf 'مقصد جدید  : همین سرور (%s:22)\n' "$DESTINATION_HOST"
printf 'کاربر SSH  : root (کلید عمومی؛ بدون ذخیره رمز)\n'
printf 'وضعیت مقصد : آماده‌باش پس از Restore\n'
printf '============================================================\n\n'
warn "سرور قدیمی باید PasarGuard سالم، Docker، ایمیج pasarguard/node:latest و هر دو نود node2 و pg-node را داشته باشد."
warn "مسیرهای مقصد باید خالی باشند. هرگونه اطلاعات موجود در مسیرهای نصب مقصد مانع اجرا می‌شود."
warn "این Worker از پورت SSH غیر از 22 پشتیبانی نمی‌کند."
printf '\n'
read -r -p "برای شروع واقعی بکاپ، انتقال و Restore عبارت START-MIGRATION را وارد کن: " FINAL_ACK
[[ "$FINAL_ACK" == "START-MIGRATION" ]] || die "عملیات انتقال به درخواست کاربر لغو شد."

say "شروع مهاجرت؛ ترمینال را نبند و سرور را خاموش نکن..."
python3 "$WORKER" run \
  --source "$SOURCE_HOST" \
  --destination "$DESTINATION_HOST" \
  --user root \
  --key "$KEY_FILE" \
  --known-hosts "$KNOWN_HOSTS" \
  --work-dir "$WORK_DIR"

printf '\n============================================================\n'
ok "فرآیند مهاجرت با موفقیت تمام شد."
printf 'گزارش و فایل‌های محافظت‌شده: %s\n' "$WORK_DIR"
printf '\nمقصد اکنون در حالت آماده‌باش است؛ نودها و پنل روشن نیستند.\n'
printf 'بعد از تغییر DNS/مسیر ترافیک و اطمینان از توقف ربات روی سرور قدیمی،\n'
printf 'برای فعال‌سازی هر دو نود و پنل، این دستور را روی سرور جدید اجرا کن:\n\n'
printf '  python3 %q activate --destination 127.0.0.1 --user root --key %q --known-hosts %q --start-nodes --start-panel\n\n' "$WORKER" "$KEY_FILE" "$KNOWN_HOSTS"
printf 'کلید خصوصی را محرمانه نگه دار: %s\n' "$KEY_FILE"
