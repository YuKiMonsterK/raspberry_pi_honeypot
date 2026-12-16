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
#     22/tcp     Cowrie 蜜罐 → 僅允許來自 tailscale0（並可限定 TRUSTED_PROXY_IPS 為 AWS EC2 中繼）
#     8501/tcp   Streamlit   → 只允許從 tailscale0 進來
#     其餘一律拒絕
#   出站（防跳板 Egress Filtering - IPv4 & IPv6 雙重隔離）：
#     主機：預設拒絕；僅放行 DNS、NTP、DHCP、Tailscale、(選用) 80/443
#     容器：預設全部拒絕主動對外、對宿主機、對宿舍區網及對 Tailscale 設備的連線，
#           僅放行「既有已建立連線的回應（ESTABLISHED,RELATED）」
#
#  【用法】
#     sudo ./setup_firewall.sh               # 套用設定（建議使用）
#     sudo ./setup_firewall.sh --status      # 只顯示目前狀態與鏈順序
#     sudo ./setup_firewall.sh --rollback    # 緊急回滾（關閉防火牆）
#     sudo ./setup_firewall.sh --no-watchdog # 不啟用自動回滾（不建議）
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
ALLOW_CONTAINER_DNS_NTP="${ALLOW_CONTAINER_DNS_NTP:-no}"
ADMIN_ALLOW_ANYWHERE="${ADMIN_ALLOW_ANYWHERE:-no}"
TRUSTED_PROXY_IPS="${TRUSTED_PROXY_IPS:-}"      # 可信 PROXY Protocol 來源 IP（空白或逗號分隔）
WATCHDOG_SECS="${WATCHDOG_SECS:-180}"

#------------------------------------------------------------------------------
# 2. 內部使用的路徑與變數
#------------------------------------------------------------------------------
EGRESS_BIN="/usr/local/sbin/honeypot-egress.sh"
EGRESS_CONF="/etc/honeypot-egress.conf"
EGRESS_UNIT="/etc/systemd/system/honeypot-egress.service"
EGRESS_TIMER="/etc/systemd/system/honeypot-egress-guard.timer"
EGRESS_GUARD_UNIT="/etc/systemd/system/honeypot-egress-guard.service"
BACKUP_DIR="/root/firewall-backup-$(date +%Y%m%d-%H%M%S)"
CONFIRM_FILE="/run/setup_firewall.confirmed"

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
    do_rollback
  fi
}
trap on_exit EXIT
trap 'exit 130' INT TERM

do_rollback() {
  local ufw_bin
  ufw_bin="$(command -v ufw || true)"
  [[ -n "$ufw_bin" ]] && "$ufw_bin" --force disable >/dev/null 2>&1 || true
  if [[ -x "$EGRESS_BIN" ]]; then
    "$EGRESS_BIN" stop >/dev/null 2>&1 || true
  fi
  systemctl stop honeypot-egress-guard.timer >/dev/null 2>&1 || true
  systemctl disable honeypot-egress-guard.timer >/dev/null 2>&1 || true
  systemctl disable honeypot-egress.service >/dev/null 2>&1 || true
  logger -t setup_firewall "防火牆已回滾（UFW 停用、蜜罐出站規則移除）" 2>/dev/null || true
  warn "已回滾：UFW 已停用、蜜罐出站規則已移除。"
  warn "原始設定備份位於 /root/firewall-backup-*/ 目錄。"
}

#------------------------------------------------------------------------------
# 5. 參數解析
#------------------------------------------------------------------------------
for arg in "$@"; do
  case "$arg" in
    --status)      MODE="status" ;;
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

if [[ "$MODE" == "rollback" ]]; then
  do_rollback
  show_status
  exit 0
fi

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
      warn "Port ${p} 上偵測到真實 sshd！蜜罐埠應只由 Cowrie 容器使用，請檢查 sshd_config。"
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
    warn "Docker 目前未運作；蜜罐出站規則會在 Docker 啟動後自動套用。"
  fi
}

#------------------------------------------------------------------------------
# 8. 備份現有設定
#------------------------------------------------------------------------------
backup_current() {
  info "備份現有防火牆設定到 ${BACKUP_DIR} ..."
  mkdir -p "$BACKUP_DIR"
  cp -a /etc/ufw "$BACKUP_DIR/ufw"
  iptables-save  > "$BACKUP_DIR/iptables.rules"  2>/dev/null || true
  ip6tables-save > "$BACKUP_DIR/ip6tables.rules" 2>/dev/null || true
  ufw status verbose > "$BACKUP_DIR/ufw-status.txt" 2>&1 || true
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
  # (1) 管理 SSH：成員 A 透過 Tailscale 連線
  if [[ "$ADMIN_ALLOW_ANYWHERE" == "yes" ]]; then
    warn "ADMIN_ALLOW_ANYWHERE=yes：管理 SSH 對所有來源開放（安全性較低）"
    ufw allow in to any port "$SSH_ADMIN_PORT" proto tcp comment 'Admin SSH (any)' >/dev/null
  else
    ufw allow in on "$TS_IF" to any port "$SSH_ADMIN_PORT" proto tcp comment 'Admin SSH via Tailscale' >/dev/null
  fi

  # (2) 蜜罐埠（PROXY Protocol 端點：僅限透過 tailscale0 連入，可再以 TRUSTED_PROXY_IPS 限定 AWS EC2 中繼）
  local p proxy_ip trusted_list
  trusted_list="${TRUSTED_PROXY_IPS//,/ }"
  if [[ -n "${trusted_list// /}" ]]; then
    for p in $HONEYPOT_PORTS; do
      for proxy_ip in $trusted_list; do
        ufw allow in on "$TS_IF" from "$proxy_ip" to any port "$p" proto tcp comment 'Cowrie PROXY Protocol trusted relay' >/dev/null
      done
    done
  else
    warn "未設定 TRUSTED_PROXY_IPS：蜜罐埠 (${HONEYPOT_PORTS}) 對 ${TS_IF} 全網段開放，建議指定 AWS EC2 Tailscale IP 以完整限制 PROXY Protocol 來源"
    for p in $HONEYPOT_PORTS; do
      ufw allow in on "$TS_IF" to any port "$p" proto tcp comment 'Cowrie honeypot via Tailscale' >/dev/null
    done
  fi

  # (3) Streamlit 儀表板：僅限 Tailscale
  ufw allow in on "$TS_IF" to any port "$DASHBOARD_PORT" proto tcp comment 'Streamlit via Tailscale' >/dev/null

  # (4) 暫時放行目前非 Tailscale 管理連線，避免中斷
  local peers peer ip
  peers="$(ss -Htn state established "( sport = :${SSH_ADMIN_PORT} )" | awk '{print $4}' | sort -u || true)"
  if [[ -n "$peers" && "$ADMIN_ALLOW_ANYWHERE" != "yes" ]]; then
    while read -r peer; do
      [[ -n "$peer" ]] || continue
      ip="${peer%:*}"; ip="${ip#[}"; ip="${ip%]}"; ip="${ip#::ffff:}"
      if is_tailscale_ip "$ip"; then
        info "目前管理連線來自 Tailscale（${ip}），無須額外白名單"
      else
        warn "目前管理連線來自非 Tailscale 位址 ${ip}，暫時加入白名單（確認穩定後請手動刪除）"
        ufw allow from "$ip" to any port "$SSH_ADMIN_PORT" proto tcp comment 'TEMP-current-ssh-session' >/dev/null
      fi
    done <<< "$peers"
  fi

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
ALLOW_CONTAINER_DNS_NTP="${ALLOW_CONTAINER_DNS_NTP}"
TRUSTED_PROXY_IPS="${TRUSTED_PROXY_IPS}"
EOF
  chmod 644 "$EGRESS_CONF"

  cat > "$EGRESS_BIN" <<'EOS'
#!/usr/bin/env bash
# honeypot-egress.sh — 蜜罐容器 IPv4 / IPv6 雙重流量過濾與 FORWARD 鏈順序鎖定
set -euo pipefail
# shellcheck disable=SC1091
source /etc/honeypot-egress.conf

CHAIN="HONEYPOT-EGRESS"
BRIDGES=("docker0" "br-+")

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
  local family="$1"   # v4 | v6
  local cmd="ipt4"
  [[ "$family" == "v6" ]] && cmd="ipt6"

  ensure_forward_order "$cmd"

  $cmd -N "$CHAIN" 2>/dev/null || $cmd -F "$CHAIN"

  # [1] 既有連線的回應一律放行（確保外部經 AWS EC2 中繼連入 Cowrie 後能正常回傳 SSH 封包）
  $cmd -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN

  # [2] 同一個橋接網路內的容器互通（若有多容器協作需求）
  for b in "${BRIDGES[@]}"; do
    $cmd -A "$CHAIN" -i "$b" -o "$b" -j RETURN
  done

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

  # [4] （選用）容器 DNS / NTP 出站
  if [[ "${ALLOW_CONTAINER_DNS_NTP}" == "yes" ]]; then
    for b in "${BRIDGES[@]}"; do
      $cmd -A "$CHAIN" -i "$b" -p udp --dport 53  -j RETURN
      $cmd -A "$CHAIN" -i "$b" -p tcp --dport 53  -j RETURN
      $cmd -A "$CHAIN" -i "$b" -p udp --dport 123 -j RETURN
    done
  fi

  # [5]【防跳板核心】容器主動發起的其他所有對外連線（含網際網路）：記錄後丟棄
  for b in "${BRIDGES[@]}"; do
    $cmd -A "$CHAIN" -i "$b" -m limit --limit 6/min --limit-burst 10 \
        -j LOG --log-prefix "HONEYPOT-EGRESS-DROP-${family}: " --log-level 4
    $cmd -A "$CHAIN" -i "$b" -j DROP
  done

  # [6] 入站精準放行：
  #     - 儀表板埠：僅限來自 Tailscale 介面
  $cmd -A "$CHAIN" -i "$TS_IF" -p tcp --dport "$DASHBOARD_PORT" -j RETURN
  $cmd -A "$CHAIN" -i "$TS_IF" -p tcp -m conntrack --ctstate DNAT --ctorigdstport "$DASHBOARD_PORT" -j RETURN

  #     - 蜜罐埠（PROXY Protocol）：僅限來自 Tailscale（若設定 TRUSTED_PROXY_IPS 則限定可信中繼 IP）
  local trusted_list="${TRUSTED_PROXY_IPS:-}"
  trusted_list="${trusted_list//,/ }"
  if [[ -n "${trusted_list// /}" ]]; then
    local proxy_ip
    for proxy_ip in $trusted_list; do
      if [[ "$family" == "v4" && "$proxy_ip" != *:* ]] || [[ "$family" == "v6" && "$proxy_ip" == *:* ]]; then
        for port in $HONEYPOT_PORTS; do
          $cmd -A "$CHAIN" -i "$TS_IF" -s "$proxy_ip" -p tcp --dport "$port" -j RETURN
          $cmd -A "$CHAIN" -i "$TS_IF" -s "$proxy_ip" -p tcp -m conntrack --ctstate DNAT --ctorigdstport "$port" -j RETURN
        done
      fi
    done
  else
    for port in $HONEYPOT_PORTS; do
      $cmd -A "$CHAIN" -i "$TS_IF" -p tcp --dport "$port" -j RETURN
      $cmd -A "$CHAIN" -i "$TS_IF" -p tcp -m conntrack --ctstate DNAT --ctorigdstport "$port" -j RETURN
    done
  fi

  # [7] 阻斷來自 Tailscale 的其他未授權容器存取（含非可信來源直連 PROXY Protocol 埠）
  $cmd -A "$CHAIN" -i "$TS_IF" -m limit --limit 6/min --limit-burst 10 \
      -j LOG --log-prefix "TS-TO-DOCKER-BLOCKED-${family}: " --log-level 4
  $cmd -A "$CHAIN" -i "$TS_IF" -j DROP

  # [8] 其他被 Docker 發布的埠（來源非 Tailscale，含從區網/外網直連蜜罐埠）：一律擋下，防止繞過 PROXY Protocol
  $cmd -A "$CHAIN" -m conntrack --ctstate DNAT -m limit --limit 6/min --limit-burst 10 \
      -j LOG --log-prefix "DOCKER-PUBLISHED-BLOCKED-${family}: " --log-level 4
  $cmd -A "$CHAIN" -m conntrack --ctstate DNAT -j DROP

  # 將 HONEYPOT-EGRESS 掛載到 DOCKER-USER 第 1 順位
  local du_first
  du_first="$($cmd -S DOCKER-USER 2>/dev/null | awk '$1=="-A" && $2=="DOCKER-USER" {print $0; exit}')"
  if [[ "$du_first" != *"-j $CHAIN"* ]]; then
    while $cmd -D DOCKER-USER -j "$CHAIN" 2>/dev/null; do :; done
    $cmd -I DOCKER-USER 1 -j "$CHAIN"
  fi
}

start() {
  apply_family_rules "v4"
  apply_family_rules "v6"
}

# 輕量級順序修復：供 timer 與服務觸發使用，確保 ts-forward 永遠不會搶在 DOCKER-USER 前面
enforce_order() {
  ensure_forward_order "ipt4"
  ensure_forward_order "ipt6"
  local du4 du6
  du4="$(ipt4 -S DOCKER-USER 2>/dev/null | awk '$1=="-A" && $2=="DOCKER-USER" {print $0; exit}')"
  du6="$(ipt6 -S DOCKER-USER 2>/dev/null | awk '$1=="-A" && $2=="DOCKER-USER" {print $0; exit}')"
  [[ "$du4" == *"-j $CHAIN"* ]] || apply_family_rules "v4"
  [[ "$du6" == *"-j $CHAIN"* ]] || apply_family_rules "v6"
}

stop() {
  for cmd in ipt4 ipt6; do
    while $cmd -D DOCKER-USER -j "$CHAIN" 2>/dev/null; do :; done
    $cmd -F "$CHAIN" 2>/dev/null || true
    $cmd -X "$CHAIN" 2>/dev/null || true
  done
}

case "${1:-}" in
  start)         start ;;
  stop)          stop ;;
  restart)       stop; start ;;
  enforce-order) enforce_order ;;
  status)
    echo "--- IPv4 ---"; ipt4 -nvL "$CHAIN"
    echo "--- IPv6 ---"; ipt6 -nvL "$CHAIN"
    ;;
  *) echo "用法：$0 {start|stop|restart|enforce-order|status}" >&2; exit 2 ;;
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
ExecReload=/usr/local/sbin/honeypot-egress.sh enforce-order
ExecStop=/usr/local/sbin/honeypot-egress.sh stop

[Install]
WantedBy=multi-user.target
EOS
  chmod 644 "$EGRESS_UNIT"

  # 10-4. systemd 順序守護定時器：防止 Tailscale 動態重建 ts-forward 時插隊到 DOCKER-USER 前面
  cat > "$EGRESS_GUARD_UNIT" <<'EOS'
[Unit]
Description=檢查並鎖定 FORWARD 鏈中 DOCKER-USER 優先順序

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/honeypot-egress.sh enforce-order
EOS
  chmod 644 "$EGRESS_GUARD_UNIT"

  cat > "$EGRESS_TIMER" <<'EOS'
[Unit]
Description=定期確認防火牆鏈順序未被 Tailscale 或 Docker 覆寫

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
start_watchdog() {
  local ufw_bin
  ufw_bin="$(command -v ufw)"
  rm -f "$CONFIRM_FILE"
  setsid nohup bash -c "
    sleep ${WATCHDOG_SECS}
    if [ ! -f '${CONFIRM_FILE}' ]; then
      '${ufw_bin}' --force disable
      '${EGRESS_BIN}' stop
      logger -t setup_firewall '逾時未確認，已自動回滾防火牆'
    fi
  " >/dev/null 2>&1 < /dev/null &
  info "已啟動自動回滾看門狗：${WATCHDOG_SECS} 秒內未確認，將自動關閉防火牆"
}

#------------------------------------------------------------------------------
# 12. 啟用規則與驗證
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

  local fwd4 fwd6
  fwd4="$(iptables -w 5 -S FORWARD | awk '$1=="-A" && $2=="FORWARD" {print $0; exit}')"
  fwd6="$(ip6tables -w 5 -S FORWARD | awk '$1=="-A" && $2=="FORWARD" {print $0; exit}')"
  if [[ "$fwd4" == *"-j DOCKER-USER"* && "$fwd6" == *"-j DOCKER-USER"* ]]; then
    ok "IPv4 與 IPv6 FORWARD 鏈首位皆為 DOCKER-USER（優先於 ts-forward）"
  else
    warn "FORWARD 鏈首位非 DOCKER-USER，嘗試重新鎖定順序..."
    "$EGRESS_BIN" enforce-order
  fi

  if timeout 6 getent hosts deb.debian.org >/dev/null 2>&1; then
    ok "主機 DNS 解析正常"
  else
    warn "主機 DNS 解析失敗，請確認網路或 /etc/resolv.conf 的 DNS 伺服器"
  fi
}

#------------------------------------------------------------------------------
# 13. 主流程
#------------------------------------------------------------------------------
main() {
  echo "=============================================================="
  echo "  Cowrie 蜜罐主機：防火牆與防跳板設定（AWS EC2 + Tailscale 版）"
  echo "  管理 SSH：${SSH_ADMIN_PORT}（${TS_IF}）｜蜜罐：${HONEYPOT_PORTS}｜儀表板：${DASHBOARD_PORT}"
  echo "=============================================================="

  preflight
  backup_current
  configure_ufw
  install_egress_service

  if (( WATCHDOG == 1 )) && [[ ! -t 0 ]]; then
    warn "偵測不到互動式終端機，無法使用確認機制，已停用自動回滾看門狗。"
    WATCHDOG=0
  fi
  (( WATCHDOG == 1 )) && start_watchdog

  enable_firewall
  verify_rules
  show_status

  if (( WATCHDOG == 1 )); then
    echo "=============================================================="
    echo " 【重要】請不要關閉這個視窗！"
    echo "  1. 另外開一個新終端機，測試能否連線："
    echo "       ssh -p ${SSH_ADMIN_PORT} <使用者>@<本機的 Tailscale IP>"
    echo "  2. 確認新連線成功後，回到這裡輸入大寫 OK 並按 Enter。"
    echo "  3. ${WATCHDOG_SECS} 秒內未確認，防火牆會自動關閉。"
    echo "=============================================================="
    local ans=""
    read -r -t "$WATCHDOG_SECS" -p "請輸入 OK 確認：" ans || true
    echo
    if [[ "$ans" == "OK" ]]; then
      local st
      st="$(ufw status || true)"
      if [[ "$st" != *"Status: active"* ]]; then
        FINISHED=1
        die "確認時間已逾時，看門狗已自動回滾。請重新執行腳本。"
      fi
      touch "$CONFIRM_FILE"
      ok "已確認，防火牆設定生效並持續保護中"
    else
      warn "未收到確認（輸入：'${ans}'），立即回滾"
      do_rollback
      FINISHED=1
      exit 1
    fi
  else
    warn "未使用自動回滾機制。若發生無法連線，請用實體螢幕鍵盤執行：sudo $0 --rollback"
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
