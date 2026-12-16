#!/usr/bin/env bash
#==============================================================================
#  setup_firewall.sh
#  Cowrie 蜜罐主機（Raspberry Pi OS Lite 64-bit）防火牆與防跳板設定
#
#  【架構說明】
#   - 外部流量路徑：Internet -> AWS EC2 中繼 -> Tailscale (tailscale0) -> 樹莓派 Cowrie
#   - 主機本身（INPUT / OUTPUT） → 使用 UFW 管理（語法簡單、不易改壞）
#   - 蜜罐容器（Docker FORWARD）  → 使用 iptables & ip6tables 的 DOCKER-USER 鏈管理
#     並強制將 DOCKER-USER 置於 FORWARD 鏈第 1 順位（在 ts-forward 之前），
#     徹底杜絕 Tailscale 規則導致封包繞過隔離的風險。
#
#  【規則總覽】
#   入站：
#     22222/tcp  管理用 SSH  → 只允許從 tailscale0 進來（成員 A 使用）
#     22/tcp     Cowrie 蜜罐 → 僅允許來自 tailscale0（必須指定 AWS EC2 中繼的 TRUSTED_PROXY_IPS）
#     8501/tcp   Streamlit   → 由 Compose 綁定 IPv4 loopback
#     其餘一律拒絕
#   出站（防跳板 Egress Filtering - IPv4 & IPv6 雙重隔離）：
#     主機：預設拒絕；僅放行 DNS、NTP、DHCP、Tailscale、(選用) 80/443
#     容器：預設全部拒絕主動對外、對宿主機、對宿舍區網及對 Tailscale 設備的連線，
#           僅放行「既有已建立連線的回應（ESTABLISHED）」
#
#  【用法】
#     sudo ./setup_firewall.sh               # 套用設定（建議使用）
#     sudo ./setup_firewall.sh --status      # 只顯示目前狀態與鏈順序
#     sudo ./setup_firewall.sh --rollback    # 緊急回滾（停止 Cowrie、還原 UFW）
#     sudo ./setup_firewall.sh --no-watchdog # 略過互動確認
#==============================================================================

set -Eeuo pipefail

#------------------------------------------------------------------------------
# 1. 可調整的設定
#------------------------------------------------------------------------------
SSH_ADMIN_PORT="${SSH_ADMIN_PORT:-22222}"      # 真實管理用 SSH 埠
HONEYPOT_PORTS="${HONEYPOT_PORTS:-22}"         # 蜜罐對外埠（空白分隔，如 "22 23"）
DASHBOARD_PORT="${DASHBOARD_PORT:-8501}"       # Streamlit 儀表板埠
TS_IF="${TS_IF:-tailscale0}"                   # Tailscale 虛擬網卡名稱

ALLOW_HOST_WEB_OUT="${ALLOW_HOST_WEB_OUT:-yes}"
ADMIN_ALLOW_ANYWHERE="${ADMIN_ALLOW_ANYWHERE:-no}"
TRUSTED_PROXY_IPS="${TRUSTED_PROXY_IPS:-}"      # 可信 PROXY Protocol 來源 IP（空白或逗號分隔）
WATCHDOG_SECS="${WATCHDOG_SECS:-180}"

#------------------------------------------------------------------------------
# 2. 內部使用的路徑與變數
#------------------------------------------------------------------------------
EGRESS_BIN="/usr/local/sbin/honeypot-egress.sh"
EGRESS_CONF="/etc/honeypot-egress.conf"
EGRESS_UNIT="/etc/systemd/system/honeypot-egress.service"
SENSOR_UNIT="/etc/systemd/system/honeypot-sensor.service"
EGRESS_TIMER="/etc/systemd/system/honeypot-egress-guard.timer"
EGRESS_GUARD_UNIT="/etc/systemd/system/honeypot-egress-guard.service"
BACKUP_DIR=""
LAST_BACKUP="/root/honeypot-firewall-backup"
export LC_ALL=C

MODE="apply"
WATCHDOG=1
FW_TOUCHED=0
FINISHED=0

#------------------------------------------------------------------------------
# 3. 輸出輔助函式
#------------------------------------------------------------------------------
if [[ -t 1 ]]; then
  C_R=$'\e[31m'; C_G=$'\e[32m'; C_Y=$'\e[33m'; C_B=$'\e[36m'; C_0=$'\e[0m'
else
  C_R=""; C_G=""; C_Y=""; C_B=""; C_0=""
fi
info() { echo "${C_B}[資訊]${C_0} $*"; }
ok()   { echo "${C_G}[完成]${C_0} $*"; }
warn() { echo "${C_Y}[警告]${C_0} $*" >&2; }
die()  { echo "${C_R}[錯誤]${C_0} $*" >&2; exit 1; }

usage() {
  sed -n '2,36p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

#------------------------------------------------------------------------------
# 4. 錯誤處理與自動回滾
#------------------------------------------------------------------------------
on_err() {
  echo "${C_R}[錯誤]${C_0} 第 $1 行指令失敗：$2" >&2
}
trap 'on_err "$LINENO" "$BASH_COMMAND"' ERR

on_exit() {
  local rc=$?
  if (( rc != 0 && FW_TOUCHED == 1 && FINISHED == 0 )); then
    warn "腳本異常結束（代碼 ${rc}），自動回滾防火牆以避免鎖死..."
    do_rollback || warn "UFW 回滾未完成，請從主機主控台檢查"
  fi
}
trap on_exit EXIT
trap 'exit 130' HUP INT TERM

stop_cowrie() {
  local names
  names="$(docker ps -a --filter 'name=^/cowrie$' --format '{{.Names}}')" || return 1
  if [[ "$names" == cowrie ]]; then
    docker update --restart=no cowrie >/dev/null || return 1
    docker stop cowrie >/dev/null || return 1
  fi
}

do_rollback() {
  systemctl stop honeypot-sensor.service 2>/dev/null || true
  systemctl stop honeypot-egress-guard.timer honeypot-egress.service 2>/dev/null || true
  rm -f /run/honeypot-firewall.policy
  stop_cowrie || { warn "無法確認 Cowrie 已停止，保留現有規則"; return 1; }
  local backup
  backup="$(cat "$LAST_BACKUP")" || return 1
  [[ -d "$backup/ufw" && -f "$backup/default-ufw" ]] || return 1
  cp -a "$backup/ufw/." /etc/ufw/ || return 1
  cp -a "$backup/default-ufw" /etc/default/ufw || return 1
  if grep -qx 'Status: active' "$backup/ufw-status.txt"; then
    ufw --force enable >/dev/null && ufw reload >/dev/null || return 1
  else
    ufw --force disable >/dev/null || return 1
  fi
  warn "已還原原有 UFW 設定，Cowrie 維持停止。"
}

#------------------------------------------------------------------------------
# 5. 參數解析
#------------------------------------------------------------------------------
for arg in "$@"; do
  case "$arg" in
    --status)      MODE="status" ;;
    --refresh-egress) MODE="refresh-egress" ;;
    --rollback)    MODE="rollback" ;;
    --no-watchdog) WATCHDOG=0 ;;
    -h|--help)     usage; exit 0 ;;
    *)             die "未知參數：$arg（使用 --help 查看說明）" ;;
  esac
done

(( EUID == 0 )) || die "請使用 root 權限執行：sudo $0"

#------------------------------------------------------------------------------
# 6. 狀態顯示
#------------------------------------------------------------------------------
show_status() {
  echo
  echo "================ UFW 防火牆狀態 ================"
  ufw status verbose || true
  echo
  echo "============ IPv4 FORWARD 鏈順序檢查（DOCKER-USER 必須在 ts-forward 前）============"
  iptables -w 5 -nvL FORWARD --line-numbers 2>/dev/null || true
  echo
  echo "============ IPv6 FORWARD 鏈順序檢查（DOCKER-USER 必須在 ts-forward 前）============"
  ip6tables -w 5 -nvL FORWARD --line-numbers 2>/dev/null || true
  echo
  echo "============ IPv4 HONEYPOT-EGRESS 鏈 ============"
  iptables -w 5 -nvL HONEYPOT-EGRESS 2>/dev/null || warn "IPv4 HONEYPOT-EGRESS 鏈不存在"
  echo
  echo "============ IPv6 HONEYPOT-EGRESS 鏈 ============"
  ip6tables -w 5 -nvL HONEYPOT-EGRESS 2>/dev/null || warn "IPv6 HONEYPOT-EGRESS 鏈不存在"
  echo
  echo "================ 目前監聽中的 TCP 埠 ================"
  ss -tlnp || true
  echo
  echo "================ 蜜罐出站與守護服務狀態 ================"
  echo "honeypot-egress.service ：$(systemctl is-enabled honeypot-egress.service 2>/dev/null || echo 未安裝) / $(systemctl is-active honeypot-egress.service 2>/dev/null || echo 未運作)"
  echo "honeypot-egress-guard   ：$(systemctl is-enabled honeypot-egress-guard.timer 2>/dev/null || echo 未安裝) / $(systemctl is-active honeypot-egress-guard.timer 2>/dev/null || echo 未運作)"
  echo
}

if [[ "$MODE" == "status" ]]; then
  show_status
  exit 0
fi

exec 9>/run/honeypot-firewall.lock
flock -n 9 || die "另一個防火牆操作正在執行"

if [[ "$MODE" == "rollback" ]]; then
  do_rollback || die "無法還原備份，請檢查主機防火牆與 Cowrie 狀態"
  show_status
  exit 0
fi

[[ "$MODE" != "refresh-egress" ]] || die "請使用完整流程更新 UFW 與容器隔離"

#------------------------------------------------------------------------------
# 7. 事前檢查
#------------------------------------------------------------------------------
is_tailscale_ip() {
  local ip="$1" o
  if [[ "$ip" =~ ^100\.([0-9]+)\. ]]; then
    o="${BASH_REMATCH[1]}"
    if (( o >= 64 && o <= 127 )); then return 0; fi
  elif [[ "${ip,,}" == fd7a:115c:a1e0:* ]]; then
    return 0
  fi
  return 1
}

preflight() {
  info "進行事前檢查..."
  TRUSTED_PROXY_IPS="$(python3 - "$TRUSTED_PROXY_IPS" <<'PY'
import ipaddress
import sys

addresses = [ipaddress.ip_address(value) for value in sys.argv[1].replace(",", " ").split()]
if not addresses or any(address not in ipaddress.ip_network("100.64.0.0/10") for address in addresses):
    sys.exit("請指定 AWS 中繼的 Tailscale IPv4 位址")
print(" ".join(dict.fromkeys(map(str, addresses))))
PY
)" || die "TRUSTED_PROXY_IPS 必須是非空的 AWS 中繼 IPv4 清單"
  [[ "$ADMIN_ALLOW_ANYWHERE" == no ]] || die "管理 SSH 必須限制於 Tailscale"

  if ! command -v ufw >/dev/null 2>&1; then
    info "未安裝 ufw，嘗試自動安裝..."
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw
  fi
  local c
  for c in ufw iptables ip6tables ss ip systemctl; do
    command -v "$c" >/dev/null 2>&1 || die "找不到必要指令：$c"
  done

  local p
  for p in $HONEYPOT_PORTS; do
    [[ "$p" != "$SSH_ADMIN_PORT" ]] || die "蜜罐埠($p) 與管理 SSH 埠相同，請檢查設定！"
  done

  local out
  out="$(ss -Hltn "sport = :${SSH_ADMIN_PORT}" || true)"
  [[ -n "$out" ]] || die "沒有任何程式在 Port ${SSH_ADMIN_PORT} 監聽！請先確認 sshd 設定，否則啟用防火牆後無法管理。"
  ok "管理 SSH 已在 Port ${SSH_ADMIN_PORT} 監聽"

  for p in $HONEYPOT_PORTS; do
    out="$(ss -Hltnp "sport = :${p}" || true)"
    if [[ "$out" == *sshd* ]]; then
      die "蜜罐埠 ${p} 偵測到真實 sshd"
    fi
  done

  if [[ "$ADMIN_ALLOW_ANYWHERE" != "yes" ]]; then
    ip link show "$TS_IF" >/dev/null 2>&1 \
      || die "找不到網卡 ${TS_IF}！請先啟動 Tailscale（sudo tailscale up），或暫時用 ADMIN_ALLOW_ANYWHERE=yes 執行。"
    systemctl is-active --quiet tailscaled \
      || warn "tailscaled 服務目前未運作，請確認 Tailscale 連線正常。"
    ok "Tailscale 網卡 ${TS_IF} 存在"
  fi

  if ! systemctl is-active --quiet docker; then
    die "Docker 必須運作，才能確認 Cowrie 已停止"
  fi
}

#------------------------------------------------------------------------------
# 8. 備份現有設定
#------------------------------------------------------------------------------
backup_current() {
  BACKUP_DIR="$(mktemp -d /root/firewall-backup-XXXXXXXX)"
  info "備份現有防火牆設定到 ${BACKUP_DIR} ..."
  cp -a /etc/ufw "$BACKUP_DIR/ufw"
  cp -a /etc/default/ufw "$BACKUP_DIR/default-ufw"
  iptables-save  > "$BACKUP_DIR/iptables.rules"  2>/dev/null || true
  ip6tables-save > "$BACKUP_DIR/ip6tables.rules" 2>/dev/null || true
  ufw status verbose > "$BACKUP_DIR/ufw-status.txt"
  printf '%s\n' "$BACKUP_DIR" > "$LAST_BACKUP"
  ok "備份完成"
}

#------------------------------------------------------------------------------
# 9. 設定 UFW（主機本身的入站 / 出站）
#------------------------------------------------------------------------------
ufw_try() { ufw "$@" >/dev/null 2>&1 || warn "非必要規則設定失敗（已略過）：ufw $*"; }

configure_ufw() {
  info "設定 UFW 規則（此時 UFW 尚未啟用，不會影響現有連線）..."
  FW_TOUCHED=1

  ufw --force reset >/dev/null

  ufw default deny incoming  >/dev/null
  ufw default deny outgoing  >/dev/null
  ufw logging low            >/dev/null

  ufw allow in  on lo >/dev/null
  ufw allow out on lo >/dev/null

  # ================= 入站規則 =================
  ufw allow in on "$TS_IF" to any port "$SSH_ADMIN_PORT" proto tcp >/dev/null
  # ================= 出站規則（主機本身）=================
  ufw allow out to any port 53  proto udp comment 'DNS'  >/dev/null
  ufw allow out to any port 53  proto tcp comment 'DNS (TCP)' >/dev/null
  ufw allow out to any port 123 proto udp comment 'NTP'  >/dev/null
  ufw allow out to any port 67  proto udp comment 'DHCP client' >/dev/null

  # Tailscale 連線所需埠
  ufw allow out to any port 3478 proto udp comment 'Tailscale STUN' >/dev/null
  ufw_try allow out proto udp from any port 41641 to any comment 'Tailscale WireGuard'

  if [[ "$ALLOW_HOST_WEB_OUT" == "yes" ]]; then
    ufw allow out to any port 80,443 proto tcp comment 'HTTP/HTTPS (apt, docker pull, Tailscale)' >/dev/null
  else
    warn "ALLOW_HOST_WEB_OUT=no：Tailscale 控制平面（443）與 apt 可能無法使用！"
  fi

  ok "UFW 規則設定完成（尚未啟用）"
}

#------------------------------------------------------------------------------
# 10. 安裝「蜜罐容器出站過濾」服務（IPv4 & IPv6 DOCKER-USER + FORWARD 順序鎖定）
#------------------------------------------------------------------------------
install_egress_service() {
  info "安裝蜜罐容器雙協定（IPv4/IPv6）出站過濾與順序守護服務..."

  cat > "$EGRESS_CONF" <<EOF
# 由 setup_firewall.sh 自動產生，請勿手動編輯（重新執行腳本會覆蓋）
TS_IF="${TS_IF}"
HONEYPOT_PORTS="${HONEYPOT_PORTS}"
DASHBOARD_PORT="${DASHBOARD_PORT}"
TRUSTED_PROXY_IPS="${TRUSTED_PROXY_IPS}"
EOF
  chmod 644 "$EGRESS_CONF"

  cat > "$EGRESS_BIN" <<'EOS'
#!/usr/bin/env bash
# honeypot-egress.sh — 蜜罐容器 IPv4 / IPv6 雙重流量過濾與 FORWARD 鏈順序鎖定
set -euo pipefail
# shellcheck disable=SC1091
source /etc/honeypot-egress.conf
export LC_ALL=C

CHAIN="HONEYPOT-EGRESS"
BRIDGES=("br-cowrie")

ipt4() { iptables -w 5 "$@"; }
ipt6() { ip6tables -w 5 "$@"; }

# 確保 FORWARD 鏈中 DOCKER-USER 永遠排在第一位（在 ts-forward 之前）
ensure_forward_order() {
  local cmd="$1"
  $cmd -N DOCKER-USER 2>/dev/null || true

  # 檢查 FORWARD 第 1 條規則是否為 -j DOCKER-USER
  local first_target
  first_target="$($cmd -S FORWARD 2>/dev/null | awk '$1=="-A" && $2=="FORWARD" {print $0; exit}')"
  if [[ "$first_target" != *"-j DOCKER-USER"* ]]; then
    while $cmd -D FORWARD -j DOCKER-USER 2>/dev/null; do :; done
    $cmd -I FORWARD 1 -j DOCKER-USER
  fi
}

apply_family_rules() {
  local family="$1" b net   # v4 | v6
  local cmd="ipt4"
  [[ "$family" == "v6" ]] && cmd="ipt6"

  ensure_forward_order "$cmd"
  if [[ "$($cmd -S INPUT | awk '$1=="-A" && !seen++ {print}')" != '-A INPUT -i br-cowrie -j DROP' ]]; then
    $cmd -I INPUT 1 -i br-cowrie -j DROP
  fi

  $cmd -N "$CHAIN" 2>/dev/null || $cmd -F "$CHAIN"

  # [1] 既有連線的回應一律放行（確保外部經 AWS EC2 中繼連入 Cowrie 後能正常回傳 SSH 封包）
  $cmd -A "$CHAIN" -m conntrack --ctstate ESTABLISHED -j RETURN

  # [2] 不為同一個橋接網路的容器互通開例外，避免蜜罐橫向存取其他容器。

  # [3] 明確阻斷容器主動存取宿舍區網、宿主機私網、Tailscale 網段（防橫向移動）
  if [[ "$family" == "v4" ]]; then
    for b in "${BRIDGES[@]}"; do
      for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16; do
        $cmd -A "$CHAIN" -i "$b" -d "$net" -m limit --limit 6/min --limit-burst 10 \
            -j LOG --log-prefix "HONEYPOT-LATERAL-DROP4: " --log-level 4
        $cmd -A "$CHAIN" -i "$b" -d "$net" -j DROP
      done
    done
  else
    for b in "${BRIDGES[@]}"; do
      for net in fc00::/7 fe80::/10 fd7a:115c:a1e0::/48; do
        $cmd -A "$CHAIN" -i "$b" -d "$net" -m limit --limit 6/min --limit-burst 10 \
            -j LOG --log-prefix "HONEYPOT-LATERAL-DROP6: " --log-level 4
        $cmd -A "$CHAIN" -i "$b" -d "$net" -j DROP
      done
    done
  fi

  # [5]【防跳板核心】容器主動發起的其他所有對外連線（含網際網路）：記錄後丟棄
  for b in "${BRIDGES[@]}"; do
    $cmd -A "$CHAIN" -i "$b" -m limit --limit 6/min --limit-burst 10 \
        -j LOG --log-prefix "HONEYPOT-EGRESS-DROP-${family}: " --log-level 4
    $cmd -A "$CHAIN" -i "$b" -j DROP
  done

  if [[ "$family" == v4 ]]; then
    local proxy_ip port
    for proxy_ip in $TRUSTED_PROXY_IPS; do
      for port in $HONEYPOT_PORTS; do
        $cmd -A "$CHAIN" -i "$TS_IF" -o br-cowrie -s "$proxy_ip" -p tcp --dport 2222 \
          -m conntrack --ctstate DNAT --ctorigdstport "$port" -j RETURN
      done
    done
  fi
  $cmd -A "$CHAIN" -o br-cowrie -j DROP
  $cmd -A "$CHAIN" -m conntrack --ctstate DNAT -j DROP

  # 將 HONEYPOT-EGRESS 掛載到 DOCKER-USER 第 1 順位
  local du_first
  du_first="$($cmd -S DOCKER-USER 2>/dev/null | awk '$1=="-A" && $2=="DOCKER-USER" {print $0; exit}')"
  if [[ "$du_first" != *"-j $CHAIN"* ]]; then
    while $cmd -D DOCKER-USER -j "$CHAIN" 2>/dev/null; do :; done
    $cmd -I DOCKER-USER 1 -j "$CHAIN"
  fi
}

policy_snapshot() {
  local cmd chain rules first expected
  for cmd in ipt4 ipt6; do
    for chain in INPUT FORWARD DOCKER-USER "$CHAIN"; do
      rules="$($cmd -S "$chain")" || return 1
      first="$(awk '$1=="-A" && !seen++ {print}' <<< "$rules")"
      case "$chain" in
        INPUT) expected="-A INPUT -i br-cowrie -j DROP" ;;
        FORWARD) expected="-A FORWARD -j DOCKER-USER" ;;
        DOCKER-USER) expected="-A DOCKER-USER -j $CHAIN" ;;
        "$CHAIN") printf '%s\n' "$rules"; continue ;;
      esac
      [[ "$first" == "$expected" ]] || return 1
    done
  done
}

start() {
  rm -f /run/honeypot-firewall.policy
  [[ -n "${TRUSTED_PROXY_IPS:-}" ]]
  [[ "$(ufw status)" == *"Status: active"* ]]
  apply_family_rules v4
  apply_family_rules v6
  policy_snapshot > /run/honeypot-firewall.policy
}

check_policy() {
  local live
  [[ "$(ufw status)" == *"Status: active"* ]] || return 1
  live="$(policy_snapshot)" || return 1
  [[ -n "$live" && "$live" == "$(cat /run/honeypot-firewall.policy)" ]]
}

check_sensor() {
  check_policy || return 1
  local network
  network="$(docker inspect --format '{{.HostConfig.NetworkMode}}' cowrie)" || return 1
  [[ "$(docker network inspect --format '{{index .Options "com.docker.network.bridge.name"}}' "$network")" == br-cowrie ]] || return 1
  [[ "$(docker inspect --format '{{.HostConfig.RestartPolicy.Name}}' cowrie)" == no ]]
}

guard() {
  check_policy && return 0
  systemctl stop honeypot-sensor.service || true
  local names
  names="$(docker ps -a --filter 'name=^/cowrie$' --format '{{.Names}}')" || return 1
  if [[ "$names" == cowrie ]]; then
    docker update --restart=no cowrie || return 1
    docker stop cowrie || return 1
  fi
  return 1
}

case "${1:-}" in
  start)         start ;;
  check)         check_policy ;;
  check-sensor)  check_sensor ;;
  guard)         guard ;;
  status)
    echo "--- IPv4 ---"; ipt4 -nvL "$CHAIN"
    echo "--- IPv6 ---"; ipt6 -nvL "$CHAIN"
    ;;
  *) echo "用法：$0 {start|check|status}" >&2; exit 2 ;;
esac
EOS
  chmod 755 "$EGRESS_BIN"

  # 10-3. systemd 主服務：綁定 docker.service 與 tailscaled.service
  cat > "$EGRESS_UNIT" <<'EOS'
[Unit]
Description=Cowrie 蜜罐容器雙協定出站過濾與鏈順序鎖定 (DOCKER-USER)
After=docker.service tailscaled.service network-online.target
Wants=docker.service tailscaled.service
PartOf=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/honeypot-egress.sh start

[Install]
WantedBy=multi-user.target docker.service
EOS
  chmod 644 "$EGRESS_UNIT"

  cat > "$SENSOR_UNIT" <<'EOS'
[Unit]
Description=Cowrie sensor with firewall startup check
After=honeypot-egress.service
BindsTo=honeypot-egress.service

[Service]
Type=simple
ExecStartPre=/usr/local/sbin/honeypot-egress.sh check-sensor
ExecStart=/usr/bin/docker start --attach cowrie
ExecStop=/usr/bin/docker stop cowrie
EOS
  chmod 644 "$SENSOR_UNIT"

  # 定期檢查隔離規則。發現規則變動時停止 Cowrie。
  cat > "$EGRESS_GUARD_UNIT" <<'EOS'
[Unit]
Description=Check Cowrie firewall and stop sensor on rule drift

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/honeypot-egress.sh guard
EOS
  chmod 644 "$EGRESS_GUARD_UNIT"

  cat > "$EGRESS_TIMER" <<'EOS'
[Unit]
Description=Check Cowrie firewall periodically

[Timer]
OnBootSec=15s
OnUnitActiveSec=30s
AccuracySec=5s

[Install]
WantedBy=timers.target
EOS
  chmod 644 "$EGRESS_TIMER"

  systemctl daemon-reload
  ok "出站過濾服務與順序守護定時器已安裝"
}

#------------------------------------------------------------------------------
# 11. 自動回滾看門狗
#------------------------------------------------------------------------------
enable_firewall() {
  info "啟用 UFW..."
  ufw --force enable >/dev/null
  info "啟用蜜罐容器雙協定出站過濾與順序守護..."
  systemctl enable honeypot-egress.service honeypot-egress-guard.timer >/dev/null 2>&1
  systemctl restart honeypot-egress.service
  systemctl restart honeypot-egress-guard.timer
  ok "防火牆已啟用"
}

verify_rules() {
  info "驗證關鍵規則與鏈順序..."
  local st
  st="$(ufw status || true)"
  [[ "$st" == *"Status: active"* ]] || die "驗證失敗：UFW 未處於啟用狀態"
  [[ "$st" == *"${SSH_ADMIN_PORT}"* ]] || die "驗證失敗：找不到 Port ${SSH_ADMIN_PORT} 的放行規則！"
  local out
  out="$(ss -Hltn "sport = :${SSH_ADMIN_PORT}" || true)"
  [[ -n "$out" ]] || die "驗證失敗：Port ${SSH_ADMIN_PORT} 不再監聽！"
  ok "管理 SSH（Port ${SSH_ADMIN_PORT}）規則存在且仍在監聽"

  "$EGRESS_BIN" check || die "防火牆鏈驗證失敗"

  if timeout 6 getent hosts deb.debian.org >/dev/null 2>&1; then
    ok "主機 DNS 解析正常"
  else
    warn "主機 DNS 解析失敗，請確認網路或 /etc/resolv.conf 的 DNS 伺服器"
  fi
}

main() {
  echo "=============================================================="
  echo "  Cowrie 蜜罐主機：防火牆與防跳板設定（AWS EC2 + Tailscale 版）"
  echo "  管理 SSH：${SSH_ADMIN_PORT}（${TS_IF}）｜蜜罐：${HONEYPOT_PORTS}｜儀表板：${DASHBOARD_PORT}"
  echo "=============================================================="

  preflight
  systemctl stop honeypot-sensor.service 2>/dev/null || true
  stop_cowrie || die "無法確認 Cowrie 已停止，防火牆未變更"
  backup_current
  systemctl stop honeypot-egress-guard.timer honeypot-egress-guard.service 2>/dev/null || true
  rm -f /run/honeypot-firewall.policy
  configure_ufw
  install_egress_service

  enable_firewall
  verify_rules
  show_status

  if (( WATCHDOG == 1 )) && [[ -t 0 ]]; then
    echo "=============================================================="
    echo " 【重要】請不要關閉這個視窗！"
    echo "  1. 另外開一個新終端機，測試能否連線："
    echo "       ssh -p ${SSH_ADMIN_PORT} <使用者>@<本機的 Tailscale IP>"
    echo "  2. 確認新連線成功後，回到這裡輸入大寫 OK 並按 Enter。"
    echo "  3. ${WATCHDOG_SECS} 秒內未確認，將還原 UFW 備份，Cowrie 維持停止。"
    echo "=============================================================="
    local ans=""
    read -r -t "$WATCHDOG_SECS" -p "請輸入 OK 確認：" ans || true
    echo
    if [[ "$ans" == "OK" ]]; then
      ok "已確認，防火牆設定生效並持續保護中"
    else
      warn "未收到確認（輸入：'${ans}'），立即回滾"
      exit 1
    fi
  else
    warn "未執行互動式連線確認。若發生無法連線，請用實體螢幕鍵盤執行：sudo $0 --rollback"
  fi

  FINISHED=1

  cat <<EOF

==============================================================
 設定完成！請執行驗證腳本進行上線前安全檢查：
   sudo bash network/verify_isolation.sh --save
==============================================================
EOF
}

main
