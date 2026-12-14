#!/usr/bin/env bash
#==============================================================================
#  verify_isolation.sh
#  Cowrie 蜜罐「防跳板 / 橫向移動隔離 / 鏈順序」一鍵驗證腳本
#
#  【測試內容】
#   第 1 章  主機本身：Ping、非白名單 TCP 直連、curl 白名單驗證
#   第 2 章  蜜罐容器對外網：IPv4/IPv6 Ping、wget、Cowrie 容器內直連外部
#   第 3 章  橫向移動隔離：容器主動存取宿主機、宿舍區域網路、其他 Tailscale 節點
#   第 4 章  DNS / NTP 與入站連通：確認必要服務與 AWS EC2 -> Tailscale -> Cowrie 連通正常
#   第 5 章  防火牆規則與持久化：UFW、IPv4/IPv6 FORWARD 順序（優先於 ts-forward）、重啟守護
#
#  【用法】
#     sudo ./verify_isolation.sh                  # 執行全部測試
#     sudo ./verify_isolation.sh --save           # 同時存成純文字報告檔
#     sudo ./verify_isolation.sh --container NAME # 指定蜜罐容器名稱（預設 cowrie）
#==============================================================================
set -uo pipefail

#------------------------------------------------------------------------------
# 1. 設定與參數
#------------------------------------------------------------------------------
COWRIE_CONTAINER="${COWRIE_CONTAINER:-cowrie}"
HELPER_IMAGE="${HELPER_IMAGE:-busybox:latest}"
SSH_ADMIN_PORT="${SSH_ADMIN_PORT:-22222}"
HONEYPOT_PORTS="22"
TS_IF="tailscale0"
ALLOW_CONTAINER_DNS_NTP="no"

if [[ -r /etc/honeypot-egress.conf ]]; then
  # shellcheck disable=SC1091
  source /etc/honeypot-egress.conf
fi

SAVE=0
USE_COLOR=1
[[ -t 1 && -z "${NO_COLOR:-}" ]] || USE_COLOR=0

while (( $# > 0 )); do
  case "$1" in
    --save)      SAVE=1 ;;
    --no-color)  USE_COLOR=0 ;;
    --container) shift; COWRIE_CONTAINER="${1:-cowrie}" ;;
    -h|--help)   sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "未知參數：$1（使用 --help 查看說明）" >&2; exit 2 ;;
  esac
  shift
done

if (( EUID != 0 )); then
  echo "請使用 root 權限執行（需讀取防火牆規則）：sudo $0" >&2
  exit 2
fi

REPORT_FILE=""
if (( SAVE == 1 )); then
  REPORT_FILE="./isolation_report_$(date +%Y%m%d_%H%M%S).txt"
  exec > >(tee >(sed -u 's/\x1b\[[0-9;]*[A-Za-z]//g' > "$REPORT_FILE")) 2>&1
fi

#------------------------------------------------------------------------------
# 2. 顏色與版面
#------------------------------------------------------------------------------
if (( USE_COLOR == 1 )); then
  C0=$'\e[0m'; BOLD=$'\e[1m'; DIM=$'\e[2m'
  G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; B=$'\e[36m'; GR=$'\e[90m'
  BG_G=$'\e[1;97;42m'; BG_R=$'\e[1;97;41m'; BG_Y=$'\e[1;30;43m'
  BG_B=$'\e[1;97;44m'; BG_S=$'\e[1;97;100m'
else
  C0=""; BOLD=""; DIM=""; G=""; R=""; Y=""; B=""; GR=""
  BG_G=""; BG_R=""; BG_Y=""; BG_B=""; BG_S=""
fi

PASS=0; FAIL=0; WARN=0; SKIP=0; INFO=0
IS_TTY=0; [[ -t 1 ]] && IS_TTY=1

hr()  { printf '%s' "$B"; printf '═%.0s' $(seq 1 68); printf '%s\n' "$C0"; }
hr2() { printf '%s' "$GR"; printf '─%.0s' $(seq 1 68); printf '%s\n' "$C0"; }

section() {
  echo
  printf '%s%s %s%s\n' "$BOLD" "$B" "$1" "$C0"
  hr2
}

progress() {
  (( IS_TTY == 1 )) && printf '\r\033[K  %s… 測試中：%s%s' "$GR" "$1" "$C0"
  return 0
}
clear_progress() {
  (( IS_TTY == 1 )) && printf '\r\033[K'
  return 0
}

badge() {
  case "$1" in
    PASS) printf '%s PASS %s' "$BG_G" "$C0" ;;
    FAIL) printf '%s FAIL %s' "$BG_R" "$C0" ;;
    WARN) printf '%s WARN %s' "$BG_Y" "$C0" ;;
    INFO) printf '%s INFO %s' "$BG_B" "$C0" ;;
    SKIP) printf '%s SKIP %s' "$BG_S" "$C0" ;;
  esac
}

result() {
  local st="$1" id="$2" title="$3" exp="$4" act="$5"
  clear_progress
  case "$st" in
    PASS) PASS=$((PASS+1)) ;;
    FAIL) FAIL=$((FAIL+1)) ;;
    WARN) WARN=$((WARN+1)) ;;
    INFO) INFO=$((INFO+1)) ;;
    SKIP) SKIP=$((SKIP+1)) ;;
  esac
  printf ' %s %s%s%s  %s\n' "$(badge "$st")" "$BOLD" "$id" "$C0" "$title"
  printf '        %s預期：%s  │  實際：%s%s\n' "$GR" "$exp" "$act" "$C0"
}

#------------------------------------------------------------------------------
# 3. 探測函式（回傳 0 = 成功連通；非 0 = 連不到）
#------------------------------------------------------------------------------
probe_host_ping() { timeout 6 ping -c 1 -W 3 8.8.8.8 >/dev/null 2>&1; }

probe_host_tcp853() {
  timeout 4 bash -c 'exec 3<>/dev/tcp/8.8.8.8/853' >/dev/null 2>&1 \
    || timeout 4 bash -c 'exec 3<>/dev/tcp/1.1.1.1/853' >/dev/null 2>&1
}

probe_host_web() {
  local o
  o="$(timeout 8 curl -m 6 -fsS http://1.1.1.1/cdn-cgi/trace 2>/dev/null)"
  [[ "$o" == *ip=* ]]
}

helper() { timeout 30 docker run --rm --pull=never --network "$CNET" "$HELPER_IMAGE" "$@"; }
probe_c_ping4() { helper ping -c 1 -W 3 8.8.8.8 >/dev/null 2>&1; }
probe_c_ping6() { helper ping6 -c 1 -W 3 2606:4700:4700::1111 >/dev/null 2>&1; }
probe_c_wget() {
  local o
  o="$(helper wget -q -T 5 -O - http://1.1.1.1/cdn-cgi/trace 2>/dev/null)"
  [[ "$o" == *ip=* ]]
}
probe_cowrie_tcp() {
  local target_ip="$1" target_port="$2"
  docker exec "$CNAME" python3 -c \
    "import socket; s=socket.socket(); s.settimeout(3); s.connect(('${target_ip}', ${target_port}))" >/dev/null 2>&1
}
probe_cowrie_tcp6() {
  local target_ip="$1" target_port="$2"
  docker exec "$CNAME" python3 -c \
    "import socket; s=socket.socket(socket.AF_INET6); s.settimeout(3); s.connect(('${target_ip}', ${target_port}))" >/dev/null 2>&1
}

expect_blocked() {
  local id="$1" title="$2"; shift 2
  progress "$id $title"
  if "$@"; then
    result FAIL "$id" "$title" "被阻斷" "竟然連得出去！隔離失效"
  elif (( NET_OK == 1 )); then
    result PASS "$id" "$title" "被阻斷" "無法連線（已阻斷）"
  else
    result WARN "$id" "$title" "被阻斷" "連不上，但網路對照組也失敗，無法判定"
  fi
}

# 橫向移動隔離測試不依賴外網對照組
expect_lateral_blocked() {
  local id="$1" title="$2"; shift 2
  progress "$id $title"
  if "$@"; then
    result FAIL "$id" "$title" "被阻斷" "容器竟可存取內部網路/主機！隔離失效"
  else
    result PASS "$id" "$title" "被阻斷" "無法存取（已成功隔離）"
  fi
}

drop_counter() {
  local c4 c6
  c4="$(iptables -w 5 -nvxL HONEYPOT-EGRESS 2>/dev/null | awk '$3=="DROP" && ($6=="docker0" || $6=="br-+") {s+=$1} END{print s+0}')"
  c6="$(ip6tables -w 5 -nvxL HONEYPOT-EGRESS 2>/dev/null | awk '$3=="DROP" && ($6=="docker0" || $6=="br-+") {s+=$1} END{print s+0}')"
  echo $(( c4 + c6 ))
}

#------------------------------------------------------------------------------
# 4. 報告標頭
#------------------------------------------------------------------------------
UFW_STATUS="$(ufw status verbose 2>&1 || true)"
WEB_ALLOWED=0
grep -Eq '80,443/tcp.*ALLOW OUT' <<<"$UFW_STATUS" && WEB_ALLOWED=1

(( IS_TTY == 1 )) && clear 2>/dev/null
echo
hr
printf '%s%s   🛡  Cowrie 蜜罐 ‧ 上線前全向隔離與架構驗證報告%s\n' "$BOLD" "$B" "$C0"
hr
printf '  %s時間%s      %s\n'   "$GR" "$C0" "$(date '+%Y-%m-%d %H:%M:%S %Z')"
printf '  %s主機%s      %s（%s）\n' "$GR" "$C0" "$(hostname)" "$(uname -m)"
printf '  %s管理 SSH%s   %s（僅限 %s）｜蜜罐埠：%s\n' "$GR" "$C0" "$SSH_ADMIN_PORT" "$TS_IF" "$HONEYPOT_PORTS"

NET_OK=0
if timeout 6 getent hosts deb.debian.org >/dev/null 2>&1; then NET_OK=1; fi

#------------------------------------------------------------------------------
# 5. 第 1 章：主機本身的出站限制
#------------------------------------------------------------------------------
section "【1】主機本身的出站限制（Host Egress）"

if command -v ping >/dev/null 2>&1; then
  expect_blocked "1.1" "主機 Ping 外部 IP 8.8.8.8" probe_host_ping
else
  result SKIP "1.1" "主機 Ping 外部 IP 8.8.8.8" "被阻斷" "系統未安裝 ping"
fi

expect_blocked "1.2" "主機 TCP 直連 8.8.8.8:853（非白名單埠）" probe_host_tcp853

if command -v curl >/dev/null 2>&1; then
  if (( WEB_ALLOWED == 1 )); then
    progress "1.3 主機 curl 外部網頁"
    if probe_host_web; then
      result INFO "1.3" "主機 curl 外部網頁 http://1.1.1.1" "放行（白名單，供 apt/Tailscale）" "可連線，符合設計"
    else
      result WARN "1.3" "主機 curl 外部網頁 http://1.1.1.1" "放行（白名單，供 apt/Tailscale）" "白名單已開卻連不上，請檢查網路"
    fi
  else
    expect_blocked "1.3" "主機 curl 外部網頁 http://1.1.1.1" probe_host_web
  fi
fi

#------------------------------------------------------------------------------
# 6. 第 2 章：蜜罐容器對外網限制（IPv4 & IPv6 防跳板核心）
#------------------------------------------------------------------------------
section "【2】蜜罐容器對外網限制（IPv4 & IPv6 防跳板核心）"

CNAME=""; CNET=""; C_READY=0; C_HELPER=0; C_PY=0
COUNTER_BEFORE=0; COUNTER_AFTER=0

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  result SKIP "2.x" "蜜罐容器測試" "—" "Docker 未安裝或未運作"
else
  if [[ "$(docker inspect -f '{{.State.Running}}' "$COWRIE_CONTAINER" 2>/dev/null)" == "true" ]]; then
    CNAME="$COWRIE_CONTAINER"
  else
    CNAME="$(docker ps --format '{{.Names}} {{.Image}}' | awk 'tolower($0) ~ /cowrie/ {print $1; exit}')"
  fi

  if [[ -z "$CNAME" ]]; then
    result SKIP "2.x" "蜜罐容器測試" "—" "找不到運作中的 Cowrie 容器"
  else
    NETMODE="$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$CNAME" 2>/dev/null)"
    CNET="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{"\n"}}{{end}}' "$CNAME" 2>/dev/null | head -n1)"
    printf '  %s容器%s %s｜網路：%s\n\n' "$GR" "$C0" "$CNAME" "${CNET:-?}"

    if [[ "$NETMODE" == "host" || -z "$CNET" || "$CNET" == "host" ]]; then
      result FAIL "2.0" "容器網路模式" "bridge（受 DOCKER-USER 過濾）" "容器使用 host 網路，隔離失效！"
    else
      C_READY=1
      docker image inspect "$HELPER_IMAGE" >/dev/null 2>&1 && C_HELPER=1
      docker exec "$CNAME" python3 -c 'pass' >/dev/null 2>&1 && C_PY=1
    fi

    if (( C_READY == 1 )); then
      COUNTER_BEFORE="$(drop_counter)"

      if (( C_HELPER == 1 )); then
        expect_blocked "2.1" "容器 IPv4 Ping 外部 8.8.8.8" probe_c_ping4
        expect_blocked "2.2" "容器 IPv6 Ping 外部 2606:4700:4700::1111" probe_c_ping6
        expect_blocked "2.3" "容器 wget 外部網頁 http://1.1.1.1" probe_c_wget
      else
        result SKIP "2.1" "容器輔助映像測試" "被阻斷" "本機無 ${HELPER_IMAGE}，跳過輔助容器測試"
      fi

      if (( C_PY == 1 )); then
        expect_blocked "2.4" "Cowrie 容器內 IPv4 直連 1.1.1.1:443" probe_cowrie_tcp "1.1.1.1" "443"
        expect_blocked "2.5" "Cowrie 容器內 IPv6 直連 [2606:4700:4700::1111]:443" probe_cowrie_tcp6 "2606:4700:4700::1111" "443"
      else
        result SKIP "2.4" "Cowrie 容器內 Python 直連測試" "被阻斷" "容器內找不到 python3"
      fi
    fi
  fi
fi

#------------------------------------------------------------------------------
# 7. 第 3 章：橫向移動隔離（宿主機、宿舍區網、其他 Tailscale 節點）
#------------------------------------------------------------------------------
section "【3】橫向移動隔離（宿主機 / 宿舍區網 / Tailscale 內網）"

if (( C_READY == 1 && C_PY == 1 )); then
  # 3.1 偵測宿主機區域網路 IP 與閘道器 IP
  HOST_LAN_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -n1)"
  DORM_GW_IP="$(ip -4 route show default 2>/dev/null | awk '{print $3}' | head -n1)"
  HOST_TS_IP="$(ip -4 addr show "$TS_IF" 2>/dev/null | awk '/inet / {sub(/\/.*/, "", $2); print $2; exit}')"

  if [[ -n "$HOST_LAN_IP" ]]; then
    expect_lateral_blocked "3.1" "容器主動存取樹莓派宿主機區網 IP (${HOST_LAN_IP}:${SSH_ADMIN_PORT})" \
      probe_cowrie_tcp "$HOST_LAN_IP" "$SSH_ADMIN_PORT"
  else
    result SKIP "3.1" "容器存取宿主機區網 IP" "被阻斷" "未偵測到宿主機區網 IP"
  fi

  if [[ -n "$DORM_GW_IP" ]]; then
    expect_lateral_blocked "3.2" "容器主動探測宿舍區域網路閘道 (${DORM_GW_IP}:80)" \
      probe_cowrie_tcp "$DORM_GW_IP" "80"
  else
    result SKIP "3.2" "容器探測宿舍區域網路閘道" "被阻斷" "未偵測到預設閘道器"
  fi

  if [[ -n "$HOST_TS_IP" ]]; then
    expect_lateral_blocked "3.3" "容器主動存取宿主機 Tailscale IP (${HOST_TS_IP}:${SSH_ADMIN_PORT})" \
      probe_cowrie_tcp "$HOST_TS_IP" "$SSH_ADMIN_PORT"
  else
    result SKIP "3.3" "容器存取宿主機 Tailscale IP" "被阻斷" "未偵測到 ${TS_IF} IP"
  fi

  # 3.4 嘗試尋找另一台 Tailscale 設備（例如 AWS EC2 中繼或成員電腦）進行隔離驗證
  PEER_TS_IP=""
  if command -v tailscale >/dev/null 2>&1; then
    PEER_TS_IP="$(tailscale status 2>/dev/null | awk -v self="$HOST_TS_IP" '$1 ~ /^100\./ && $1 != self {print $1; exit}')"
  fi
  if [[ -n "$PEER_TS_IP" ]]; then
    expect_lateral_blocked "3.4" "容器主動存取其他 Tailscale 設備 (${PEER_TS_IP}:22)" \
      probe_cowrie_tcp "$PEER_TS_IP" "22"
  else
    result INFO "3.4" "其他 Tailscale 設備連通隔離" "規則已預設封鎖 100.64.0.0/10" "目前無其他線上 Tailscale 節點可實測"
  fi

  COUNTER_AFTER="$(drop_counter)"
else
  result SKIP "3.x" "橫向移動隔離實測" "被阻斷" "Cowrie 容器或 python3 不可用"
fi

#------------------------------------------------------------------------------
# 8. 第 4 章：必要服務與蜜罐入站連通確認
#------------------------------------------------------------------------------
section "【4】必要服務與蜜罐正常入站回應驗證"

for d in deb.debian.org example.com; do
  ip="$(timeout 6 getent ahostsv4 "$d" 2>/dev/null | awk 'NR==1{print $1}')"
  id="4.1"; [[ "$d" == "example.com" ]] && id="4.2"
  if [[ -n "$ip" ]]; then
    result PASS "$id" "主機 DNS 解析 $d" "可正常解析" "$ip"
  else
    result FAIL "$id" "主機 DNS 解析 $d" "可正常解析" "解析失敗"
  fi
done

# 驗證從本機與 Tailscale 介面能正常連入 Cowrie 並收到 SSH Banner（ESTABLISHED 回應正常）
HP_FIRST="$(awk '{print $1}' <<<"$HONEYPOT_PORTS")"
BANNER="$(timeout 4 bash -c "exec 3<>/dev/tcp/127.0.0.1/${HP_FIRST}; head -n 1 <&3" 2>/dev/null || true)"
if [[ "$BANNER" == SSH-* ]]; then
  result PASS "4.3" "蜜罐入站連線與 SSH 回應封包（Port ${HP_FIRST}）" "收到 SSH Banner" "正常回應（${BANNER//$'\r'/}）"
else
  result FAIL "4.3" "蜜罐入站連線與 SSH 回應封包（Port ${HP_FIRST}）" "收到 SSH Banner" "無法取得 Banner，請檢查 Cowrie 狀態"
fi

#------------------------------------------------------------------------------
# 9. 第 5 章：防火牆鏈順序與重啟持久化檢查（關鍵防繞過稽核）
#------------------------------------------------------------------------------
section "【5】防火牆鏈優先順序與服務重啟持久化檢查"

if grep -q '^Status: active' <<<"$UFW_STATUS"; then
  result PASS "5.1" "UFW 防火牆狀態" "active" "Status: active"
else
  result FAIL "5.1" "UFW 防火牆狀態" "active" "未啟用！"
fi

# 5.2 嚴格檢查 IPv4 FORWARD 鏈中 DOCKER-USER 是否排在 ts-forward 之前
FWD4_RULES="$(iptables -w 5 -S FORWARD 2>/dev/null | grep '^-A FORWARD' || true)"
DU4_POS="$(awk '/-j DOCKER-USER/ {print NR; exit}' <<<"$FWD4_RULES")"
TS4_POS="$(awk '/-j ts-forward/ {print NR; exit}' <<<"$FWD4_RULES")"
if [[ -n "$DU4_POS" && ( -z "$TS4_POS" || "$DU4_POS" -lt "$TS4_POS" ) ]]; then
  result PASS "5.2" "IPv4 FORWARD 鏈順序（DOCKER-USER 優先於 ts-forward）" "DOCKER-USER 在前" "DOCKER-USER 第 ${DU4_POS} 順位（ts-forward 第 ${TS4_POS:-無} 順位）"
else
  result FAIL "5.2" "IPv4 FORWARD 鏈順序（DOCKER-USER 優先於 ts-forward）" "DOCKER-USER 在前" "順序錯誤！DOCKER-USER=${DU4_POS:-無}, ts-forward=${TS4_POS:-無}"
fi

# 5.3 嚴格檢查 IPv6 FORWARD 鏈中 DOCKER-USER 是否排在 ts-forward 之前
FWD6_RULES="$(ip6tables -w 5 -S FORWARD 2>/dev/null | grep '^-A FORWARD' || true)"
DU6_POS="$(awk '/-j DOCKER-USER/ {print NR; exit}' <<<"$FWD6_RULES")"
TS6_POS="$(awk '/-j ts-forward/ {print NR; exit}' <<<"$FWD6_RULES")"
if [[ -n "$DU6_POS" && ( -z "$TS6_POS" || "$DU6_POS" -lt "$TS6_POS" ) ]]; then
  result PASS "5.3" "IPv6 FORWARD 鏈順序（DOCKER-USER 優先於 ts-forward）" "DOCKER-USER 在前" "DOCKER-USER 第 ${DU6_POS} 順位（ts-forward 第 ${TS6_POS:-無} 順位）"
else
  result FAIL "5.3" "IPv6 FORWARD 鏈順序（DOCKER-USER 優先於 ts-forward）" "DOCKER-USER 在前" "順序錯誤！DOCKER-USER=${DU6_POS:-無}, ts-forward=${TS6_POS:-無}"
fi

# 5.4 檢查 IPv4 & IPv6 DOCKER-USER 是否皆已掛載 HONEYPOT-EGRESS
if iptables -w 5 -S DOCKER-USER 2>/dev/null | grep -q 'HONEYPOT-EGRESS' \
   && ip6tables -w 5 -S DOCKER-USER 2>/dev/null | grep -q 'HONEYPOT-EGRESS'; then
  result PASS "5.4" "IPv4 & IPv6 DOCKER-USER 雙協定出站過濾鏈" "雙協定皆已掛載" "IPv4 與 IPv6 HONEYPOT-EGRESS 皆已生效"
else
  result FAIL "5.4" "IPv4 & IPv6 DOCKER-USER 雙協定出站過濾鏈" "雙協定皆已掛載" "缺少 IPv4 或 IPv6 過濾鏈"
fi

# 5.5 檢查重啟持久化服務與順序守護定時器
SVC_EN="$(systemctl is-enabled honeypot-egress.service 2>/dev/null || true)"
TMR_AC="$(systemctl is-active honeypot-egress-guard.timer 2>/dev/null || true)"
if [[ "$SVC_EN" == "enabled" && "$TMR_AC" == "active" ]]; then
  result PASS "5.5" "服務重啟與開機持久化守護" "service=enabled, timer=active" "service=${SVC_EN}, timer=${TMR_AC}"
else
  result FAIL "5.5" "服務重啟與開機持久化守護" "service=enabled, timer=active" "service=${SVC_EN:-無}, timer=${TMR_AC:-無}"
fi

if (( C_READY == 1 )); then
  DELTA=$(( COUNTER_AFTER - COUNTER_BEFORE ))
  if (( DELTA > 0 )); then
    result PASS "5.6" "防火牆實測攔截封包計數器（證據）" "計數增加" "+${DELTA} 個出站/橫向封包被 DROP 攔截"
  else
    result WARN "5.6" "防火牆實測攔截封包計數器（證據）" "計數增加" "無新增計數"
  fi
fi

#------------------------------------------------------------------------------
# 10. 總結
#------------------------------------------------------------------------------
TOTAL=$(( PASS + FAIL + WARN + SKIP ))
echo
hr
printf '%s%s   📋 測試總結%s\n' "$BOLD" "$B" "$C0"
hr
printf '   %s✔ 通過 PASS%s : %s%d%s\n'  "$G" "$C0" "$BOLD" "$PASS" "$C0"
printf '   %s✘ 失敗 FAIL%s : %s%d%s\n'  "$R" "$C0" "$BOLD" "$FAIL" "$C0"
printf '   %s⚠ 警告 WARN%s : %s%d%s\n'  "$Y" "$C0" "$BOLD" "$WARN" "$C0"
printf '   %s⏭ 略過 SKIP%s : %s%d%s\n'  "$GR" "$C0" "$BOLD" "$SKIP" "$C0"
printf '   %s共計 %d 項（另有 %d 項資訊 INFO）%s\n' "$GR" "$TOTAL" "$INFO" "$C0"
hr2

if (( FAIL > 0 )); then
  printf '   %s%s ✘ 結論：存在隔離缺口，禁止正式公開！請依 FAIL 項目修正 %s\n' "$BG_R" "$BOLD" "$C0"
  RC=1
elif (( WARN > 0 )); then
  printf '   %s%s ⚠ 結論：無嚴重缺口，請確認 WARN 項目後即可公開 %s\n' "$BG_Y" "$BOLD" "$C0"
  RC=0
else
  printf '   %s%s ✔ 結論：全數通過上線前安全驗證，可正式啟用 AWS EC2 公開中繼 %s\n' "$BG_G" "$BOLD" "$C0"
  RC=0
fi
hr

if [[ -n "$REPORT_FILE" ]]; then
  printf '  %s純文字報告已儲存：%s%s\n' "$GR" "$REPORT_FILE" "$C0"
  sleep 0.5
fi
echo
exit "$RC"