#!/usr/bin/env bash
#==============================================================================
#  verify_isolation.sh
#  Cowrie 蜜罐「防跳板 / 橫向移動隔離 / 鏈順序 / 容器安全」一鍵驗證腳本
#
#  【測試內容】
#   第 1 章  主機本身：Ping、非白名單 TCP 直連、curl 白名單驗證
#   第 2 章  蜜罐容器：權限/資源限制/埠映射、IPv4/IPv6 Ping、wget、容器內直連外部
#   第 3 章  橫向移動隔離：容器主動存取宿主機（區網/Tailscale/Bridge 閘道）、區網、其他 Tailscale 節點
#   第 4 章  DNS / NTP 與監聽連通：確認必要服務與管理 SSH / 蜜罐監聽狀態
#   第 5 章  防火牆規則與持久化：UFW 預設政策、PROXY Protocol 可信來源限制、
#            IPv4/IPv6 FORWARD 順序（優先於 ts-forward）、重啟守護、DROP 計數
#
#  【判定原則】
#   「預期被阻斷」的測試：連不上 = PASS；連得上 = FAIL（隔離失效！）
#   為避免「網路本身壞掉」造成誤判，腳本會先用 DNS 當對照組，
#   對照組失敗時，被阻斷的項目會標示 WARN（無法判定）而非 PASS。
#
#  【用法】
#     sudo ./verify_isolation.sh                  # 執行全部測試
#     sudo ./verify_isolation.sh --save           # 同時存成純文字報告檔
#     sudo ./verify_isolation.sh --container NAME # 指定蜜罐容器名稱（預設 cowrie）
#     sudo ./verify_isolation.sh --no-color       # 關閉彩色（亦支援 NO_COLOR 環境變數）
#
#  【環境變數】
#     COWRIE_CONTAINER     蜜罐容器名稱（預設 cowrie，找不到會自動搜尋含 cowrie 的容器）
#     DASHBOARD_CONTAINER  儀表板容器名稱（預設 honeypot-dashboard）
#     HELPER_IMAGE         測試用輔助映像（預設 busybox:latest）
#     SSH_ADMIN_PORT       管理 SSH 埠（預設 22222）
#
#  注意：本腳本「不使用 set -e」，因為「測試失敗」本來就是正常的預期結果，
#        由腳本自行統計 PASS/FAIL；僅全部項目可確認且無 FAIL/WARN/SKIP 時回傳 0。
#==============================================================================
set -uo pipefail

#------------------------------------------------------------------------------
# 1. 設定與參數
#------------------------------------------------------------------------------
COWRIE_CONTAINER="${COWRIE_CONTAINER:-cowrie}"
DASHBOARD_CONTAINER="${DASHBOARD_CONTAINER:-honeypot-dashboard}"
HELPER_IMAGE="${HELPER_IMAGE:-busybox:latest}"
SSH_ADMIN_PORT="${SSH_ADMIN_PORT:-22222}"
HONEYPOT_PORTS="22"
DASHBOARD_PORT="8501"
TS_IF="tailscale0"
ALLOW_CONTAINER_DNS_NTP="no"
TRUSTED_PROXY_IPS=""

# 讀取 setup_firewall.sh 產生的設定檔，使本腳本與實際設定一致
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
    --container)
      (( $# >= 2 )) || { echo "缺少 --container 參數值" >&2; exit 2; }
      shift
      COWRIE_CONTAINER="$1"
      ;;
    -h|--help)   sed -n '2,33p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "未知參數：$1（使用 --help 查看說明）" >&2; exit 2 ;;
  esac
  shift
done

if (( EUID != 0 )); then
  echo "請使用 root 權限執行（需讀取防火牆規則）：sudo $0" >&2
  exit 2
fi

# --save：同時把畫面輸出存成「去除顏色碼」的純文字檔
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

# 顯示「測試中」提示（只在互動終端機，結果出來後會被覆蓋，截圖更乾淨）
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

# result 狀態 編號 標題 預期 實際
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
  timeout 8 docker exec "$CNAME" python3 -c \
    "import socket; s=socket.socket(); s.settimeout(3); s.connect(('${target_ip}', ${target_port}))" >/dev/null 2>&1
}
probe_cowrie_tcp6() {
  local target_ip="$1" target_port="$2"
  timeout 8 docker exec "$CNAME" python3 -c \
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

# 容器探測若失敗，需看到過濾鏈的 DROP 計數增加才能歸因於防火牆。
expect_container_blocked() {
  local id="$1" title="$2" before after; shift 2
  before="$(drop_counter)"
  progress "$id $title"
  if "$@"; then
    result FAIL "$id" "$title" "被阻斷" "容器連得出去，隔離失效"
  else
    after="$(drop_counter)"
    if (( after > before )); then
      result PASS "$id" "$title" "被阻斷" "無法連線，且 Cowrie 的 DROP 計數增加"
    else
      result WARN "$id" "$title" "被阻斷" "無法連線，但 DROP 計數未增加，無法歸因於防火牆"
    fi
  fi
}

# 橫向移動隔離測試不依賴外網對照組；也不能把目標拒絕連線當成防火牆 PASS。
expect_lateral_blocked() {
  local id="$1" title="$2" before after; shift 2
  before="$(drop_counter)"
  progress "$id $title"
  if "$@"; then
    result FAIL "$id" "$title" "被阻斷" "容器竟可存取內部網路/主機！隔離失效"
  else
    after="$(drop_counter)"
    if (( after > before )); then
      result PASS "$id" "$title" "被阻斷" "無法連線，且 Cowrie 的 DROP 計數增加"
    else
      result WARN "$id" "$title" "被阻斷" "無法連線，但轉送鏈與 INPUT 的 DROP 計數均未增加"
    fi
  fi
}

# iptables -nvxL 欄位：pkts bytes target prot opt in out。
drop_counter() {
  local command chain rules total=0
  for command in iptables ip6tables; do
    for chain in HONEYPOT-EGRESS INPUT; do
      rules="$("$command" -w 5 -nvxL "$chain" 2>/dev/null)" || continue
      total=$(( total + $(awk '$3=="DROP" && $6=="br-cowrie" {s+=$1} END{printf "%.0f", s}' <<< "$rules") ))
    done
  done
  printf '%s\n' "$total"
}

#------------------------------------------------------------------------------
# 4. 報告標頭與網路對照組
#------------------------------------------------------------------------------
UFW_STATUS="$(ufw status verbose 2>&1 || true)"
WEB_ALLOWED=0
grep -Eq '80,443/tcp.*ALLOW OUT' <<<"$UFW_STATUS" && WEB_ALLOWED=1

(( IS_TTY == 1 )) && clear 2>/dev/null
echo
hr
printf '%s%s   🛡  Cowrie 蜜罐 ‧ 上線前全向隔離與架構驗證報告%s\n' "$BOLD" "$B" "$C0"
hr
printf '  %s時間%s        %s\n'   "$GR" "$C0" "$(date '+%Y-%m-%d %H:%M:%S %Z')"
printf '  %s主機%s        %s（%s）\n' "$GR" "$C0" "$(hostname)" "$(uname -m)"
printf '  %s核心%s        %s\n'   "$GR" "$C0" "$(uname -r)"
printf '  %s管理 SSH%s    %s（僅限 %s）｜蜜罐埠：%s\n' "$GR" "$C0" "$SSH_ADMIN_PORT" "$TS_IF" "$HONEYPOT_PORTS"
printf '  %s可信代理%s    %s\n' "$GR" "$C0" "${TRUSTED_PROXY_IPS:-未指定（僅限 ${TS_IF}）}"
if (( WEB_ALLOWED == 1 )); then
  printf '  %s主機 80/443%s 白名單：開啟（apt / Tailscale 需要）\n' "$GR" "$C0"
else
  printf '  %s主機 80/443%s 白名單：關閉\n' "$GR" "$C0"
fi

NET_OK=0
if timeout 6 getent hosts deb.debian.org >/dev/null 2>&1; then NET_OK=1; fi

#------------------------------------------------------------------------------
# 5. 第 1 章：主機本身的出站限制
#------------------------------------------------------------------------------
section "【1】主機本身的出站限制（Host Egress）"

if command -v ping >/dev/null 2>&1; then
  expect_blocked "1.1" "主機 Ping 外部 IP 8.8.8.8" probe_host_ping
else
  result SKIP "1.1" "主機 Ping 外部 IP 8.8.8.8" "被阻斷" "系統未安裝 ping（apt install iputils-ping）"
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
else
  result SKIP "1.3" "主機 curl 外部網頁 http://1.1.1.1" "—" "系統未安裝 curl"
fi

#------------------------------------------------------------------------------
# 6. 第 2 章：蜜罐容器安全組態與對外網限制（IPv4 & IPv6 防跳板核心）
#------------------------------------------------------------------------------
section "【2】蜜罐容器安全組態與對外網限制（IPv4 & IPv6 防跳板核心）"

CNAME=""; CNET=""; C_READY=0; C_HELPER=0; C_PY=0
COUNTER_BEFORE=0; COUNTER_AFTER=0

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  result SKIP "2.x" "蜜罐容器測試" "—" "Docker 未安裝或未運作"
else
  if [[ "$(docker inspect -f '{{.State.Running}}' "$COWRIE_CONTAINER" 2>/dev/null || true)" == "true" ]]; then
    CNAME="$COWRIE_CONTAINER"
  else
    CNAME="$(docker ps --format '{{.Names}} {{.Image}}' | awk 'tolower($0) ~ /cowrie/ {print $1; exit}')"
  fi

  if [[ -z "$CNAME" ]]; then
    result SKIP "2.x" "蜜罐容器測試" "—" "找不到運作中的 Cowrie 容器（可用 --container 指定）"
  else
    NETMODE="$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$CNAME" 2>/dev/null || true)"
    CNET="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{"\n"}}{{end}}' "$CNAME" 2>/dev/null | head -n1 || true)"
    printf '  %s容器%s %s｜網路：%s\n\n' "$GR" "$C0" "$CNAME" "${CNET:-?}"

    if [[ "$NETMODE" == "host" || -z "$CNET" || "$CNET" == "host" ]]; then
      result FAIL "2.0" "容器網路模式（非 Host Network）" "bridge（受 DOCKER-USER 過濾）" "使用 host 網路，隔離失效！"
    else
      result PASS "2.0" "容器網路模式（非 Host Network）" "bridge（受 DOCKER-USER 過濾）" "${CNET}（NetworkMode=${NETMODE}）"
      C_READY=1
      docker image inspect "$HELPER_IMAGE" >/dev/null 2>&1 && C_HELPER=1
      timeout 8 docker exec "$CNAME" python3 -c 'pass' >/dev/null 2>&1 && C_PY=1
    fi

    # 2.0a 非特權容器與 Capabilities 檢查
    PRIV_MODE="$(docker inspect -f '{{.HostConfig.Privileged}}' "$CNAME" 2>/dev/null || true)"
    if [[ "$PRIV_MODE" == "false" ]]; then
      result PASS "2.0a" "Cowrie 非特權容器" "Privileged=false" "Privileged=false"
    else
      result FAIL "2.0a" "Cowrie 非特權容器" "Privileged=false" "Privileged=${PRIV_MODE:-未知}"
    fi

    CAP_ADD="$(docker inspect -f '{{.HostConfig.CapAdd}}' "$CNAME" 2>/dev/null || true)"
    if [[ -z "$CAP_ADD" || "$CAP_ADD" == "[]" || "$CAP_ADD" == "<no value>" ]]; then
      result PASS "2.0b" "Cowrie 額外 Capabilities" "未額外添加" "無額外 CapAdd"
    else
      result WARN "2.0b" "Cowrie 額外 Capabilities" "未額外添加" "已添加 ${CAP_ADD}"
    fi

    # 2.0c 記憶體、CPU、PID 數量限制檢查
    MEM_LIM="$(docker inspect -f '{{.HostConfig.Memory}}' "$CNAME" 2>/dev/null || true)"
    MEM_SUPPORT="$(docker info --format '{{.MemoryLimit}}' 2>/dev/null || true)"
    if [[ "$MEM_SUPPORT" == false ]]; then
      result FAIL "2.0c" "Cowrie 記憶體限制" "主機支援並已套用上限" "Docker 主機不支援記憶體限制，請先檢查 memory cgroup"
    elif [[ "$MEM_LIM" =~ ^[0-9]+$ ]] && (( MEM_LIM > 0 )); then
      result PASS "2.0c" "Cowrie 記憶體限制" "已設定上限" "$(( MEM_LIM / 1024 / 1024 )) MiB"
    else
      result FAIL "2.0c" "Cowrie 記憶體限制" "已設定上限" "容器沒有上限，請依 Compose 重新建立並核對 512 MiB"
    fi

    CPU_NANO="$(docker inspect -f '{{.HostConfig.NanoCpus}}' "$CNAME" 2>/dev/null || echo 0)"
    CPU_QUOTA="$(docker inspect -f '{{.HostConfig.CpuQuota}}' "$CNAME" 2>/dev/null || echo 0)"
    if [[ "$CPU_NANO" =~ ^[0-9]+$ ]] && (( CPU_NANO > 0 )); then
      result PASS "2.0d" "Cowrie CPU 限制" "已設定上限" "$(awk -v n="$CPU_NANO" 'BEGIN{printf "%.2f CPUs", n/1000000000}')"
    elif [[ "$CPU_QUOTA" =~ ^[0-9]+$ ]] && (( CPU_QUOTA > 0 )); then
      result PASS "2.0d" "Cowrie CPU 限制" "已設定上限" "CpuQuota=${CPU_QUOTA}"
    else
      result FAIL "2.0d" "Cowrie CPU 限制" "已設定上限" "無限制"
    fi

    PIDS_LIM="$(docker inspect -f '{{.HostConfig.PidsLimit}}' "$CNAME" 2>/dev/null || echo 0)"
    if [[ "$PIDS_LIM" =~ ^[0-9]+$ ]] && (( PIDS_LIM > 0 )); then
      result PASS "2.0e" "Cowrie PID 數量限制" "已設定上限" "PidsLimit=${PIDS_LIM}"
    else
      result FAIL "2.0e" "Cowrie PID 數量限制" "已設定上限" "未設定"
    fi

    # 2.0f Cowrie Port Mapping 檢查
    PORT_MAP="$(docker port "$CNAME" 2222/tcp 2>/dev/null | head -n1 || true)"
    TS_BIND_IP="$(ip -4 addr show "$TS_IF" 2>/dev/null | awk '/inet / {sub(/\/.*/, "", $2); print $2; exit}' || true)"
    if [[ -z "$PORT_MAP" ]]; then
      result FAIL "2.0f" "Cowrie Port Mapping" "僅發布至 Tailscale IP" "docker ps 未顯示 2222/tcp 發布埠"
    elif [[ "$PORT_MAP" == 0.0.0.0:* || "$PORT_MAP" == "[::]:"* || "$PORT_MAP" == :::* ]]; then
      result FAIL "2.0f" "Cowrie Port Mapping" "僅發布至 Tailscale IP" "發布於全介面（${PORT_MAP}），可能繞過中繼"
    elif [[ -n "$TS_BIND_IP" && "$PORT_MAP" == "$TS_BIND_IP:"* ]]; then
      result PASS "2.0f" "Cowrie Port Mapping" "僅發布至 Tailscale IP" "${PORT_MAP} -> 2222/tcp"
    else
      result WARN "2.0f" "Cowrie Port Mapping" "僅發布至 Tailscale IP" "實際 ${PORT_MAP}，Tailscale IP=${TS_BIND_IP:-未偵測到}"
    fi

    # 2.0g Dashboard 容器運行狀態
    DASH_NAME=""
    if [[ "$(docker inspect -f '{{.State.Running}}' "$DASHBOARD_CONTAINER" 2>/dev/null || true)" == "true" ]]; then
      DASH_NAME="$DASHBOARD_CONTAINER"
    else
      DASH_NAME="$(docker ps --format '{{.Names}} {{.Image}}' | awk 'tolower($0) ~ /dashboard/ {print $1; exit}')"
    fi
    if [[ -n "$DASH_NAME" ]]; then
      result PASS "2.0g" "Dashboard 容器狀態" "運行中" "運行中（${DASH_NAME}）"
      DASH_MAP="$(docker port "$DASH_NAME" 8501/tcp 2>/dev/null | head -n1 || true)"
      if [[ "$DASH_MAP" == 127.0.0.1:* || "$DASH_MAP" == "[::1]:"* ]]; then
        result PASS "2.0h" "Dashboard 本機發布" "綁定 loopback" "${DASH_MAP}"
      elif [[ -z "$DASH_MAP" ]]; then
        result WARN "2.0h" "Dashboard Tailscale 連線" "Tailscale 裝置可連線" "未偵測到容器發布埠"
      else
        result INFO "2.0h" "Dashboard 發布位址" "需另行測試遠端連線" "$DASH_MAP"
      fi
    else
      result WARN "2.0g" "Dashboard 容器狀態" "運行中" "目前未出現在運行中容器清單"
    fi

    if (( C_READY == 1 )); then
      COUNTER_BEFORE="$(drop_counter)"

      if (( C_HELPER == 1 )); then
        expect_container_blocked "2.1" "容器 IPv4 Ping 外部 8.8.8.8" probe_c_ping4
        expect_container_blocked "2.2" "容器 IPv6 Ping 外部 2606:4700:4700::1111" probe_c_ping6
        expect_container_blocked "2.3" "容器 wget 外部網頁 http://1.1.1.1" probe_c_wget
      else
        result SKIP "2.1" "容器輔助映像測試" "被阻斷" "本機無 ${HELPER_IMAGE}（可先 docker pull ${HELPER_IMAGE} 後重跑）"
      fi

      if (( C_PY == 1 )); then
        expect_container_blocked "2.4" "Cowrie 容器內 IPv4 直連 1.1.1.1:443" probe_cowrie_tcp "1.1.1.1" "443"
        expect_container_blocked "2.5" "Cowrie 容器內 IPv6 直連 [2606:4700:4700::1111]:443" probe_cowrie_tcp6 "2606:4700:4700::1111" "443"
      else
        result SKIP "2.4" "Cowrie 容器內 Python 直連測試" "被阻斷" "容器內找不到 python3"
      fi

      COUNTER_AFTER="$(drop_counter)"
    fi
  fi
fi

#------------------------------------------------------------------------------
# 7. 第 3 章：橫向移動隔離（宿主機、宿舍區網、其他 Tailscale 節點）
#------------------------------------------------------------------------------
section "【3】橫向移動隔離（宿主機 / 宿舍區網 / Tailscale 內網）"

if (( C_READY == 1 && C_PY == 1 )); then
  HOST_LAN_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -n1 || true)"
  DORM_GW_IP="$(ip -4 route show default 2>/dev/null | awk '{print $3}' | head -n1 || true)"
  HOST_TS_IP="$(ip -4 addr show "$TS_IF" 2>/dev/null | awk '/inet / {sub(/\/.*/, "", $2); print $2; exit}' || true)"
  BRIDGE_GW_IP="$(docker network inspect -f '{{range .IPAM.Config}}{{println .Gateway}}{{end}}' "$CNET" 2>/dev/null | awk '/^[0-9]+\./ {print $1; exit}' || true)"

  if [[ -n "$HOST_LAN_IP" ]]; then
    expect_lateral_blocked "3.1" "容器主動存取宿主機區網 IP (${HOST_LAN_IP}:${SSH_ADMIN_PORT})" \
      probe_cowrie_tcp "$HOST_LAN_IP" "$SSH_ADMIN_PORT"
  else
    result SKIP "3.1" "容器存取宿主機區網 IP" "被阻斷" "未偵測到宿主機區網 IP"
  fi

  if [[ -n "$DORM_GW_IP" ]]; then
    expect_lateral_blocked "3.2" "容器主動探測區域網路閘道 (${DORM_GW_IP}:80)" \
      probe_cowrie_tcp "$DORM_GW_IP" "80"
  else
    result SKIP "3.2" "容器探測區域網路閘道" "被阻斷" "未偵測到預設閘道器"
  fi

  if [[ -n "$HOST_TS_IP" ]]; then
    expect_lateral_blocked "3.3" "容器主動存取宿主機 Tailscale IP (${HOST_TS_IP}:${SSH_ADMIN_PORT})" \
      probe_cowrie_tcp "$HOST_TS_IP" "$SSH_ADMIN_PORT"
  else
    result SKIP "3.3" "容器存取宿主機 Tailscale IP" "被阻斷" "未偵測到 ${TS_IF} IP"
  fi

  if [[ -n "$BRIDGE_GW_IP" ]]; then
    expect_lateral_blocked "3.4" "容器主動存取宿主機 Bridge 閘道 (${BRIDGE_GW_IP}:${SSH_ADMIN_PORT})" \
      probe_cowrie_tcp "$BRIDGE_GW_IP" "$SSH_ADMIN_PORT"
    expect_lateral_blocked "3.5" "容器主動存取宿主機儀表板埠 (${BRIDGE_GW_IP}:${DASHBOARD_PORT})" \
      probe_cowrie_tcp "$BRIDGE_GW_IP" "$DASHBOARD_PORT"
  else
    result SKIP "3.4" "容器存取宿主機 Bridge 閘道" "被阻斷" "未偵測到容器 Bridge 閘道 IP"
  fi

  PEER_TS_IP=""
  if command -v tailscale >/dev/null 2>&1; then
    PEER_TS_IP="$(tailscale status 2>/dev/null | awk -v self="$HOST_TS_IP" '$1 ~ /^100\./ && $1 != self {print $1; exit}' || true)"
  fi
  if [[ -n "$PEER_TS_IP" ]]; then
    expect_lateral_blocked "3.6" "容器主動存取其他 Tailscale 設備 (${PEER_TS_IP}:22)" \
      probe_cowrie_tcp "$PEER_TS_IP" "22"
  else
    result INFO "3.6" "其他 Tailscale 設備連通隔離" "規則已預設封鎖 100.64.0.0/10" "目前無其他線上 Tailscale 節點可實測"
  fi

  COUNTER_AFTER="$(drop_counter)"
else
  result SKIP "3.x" "橫向移動隔離實測" "被阻斷" "Cowrie 容器或 python3 不可用"
fi

#------------------------------------------------------------------------------
# 8. 第 4 章：必要服務與監聽狀態確認
#------------------------------------------------------------------------------
section "【4】必要服務與監聽狀態確認"

NS_LIST="$(awk '/^nameserver/ {printf "%s ", $2}' /etc/resolv.conf 2>/dev/null || true)"
result INFO "4.0" "目前使用的 DNS 伺服器" "—" "${NS_LIST:-（未偵測到）}"

for d in deb.debian.org example.com; do
  progress "4.x DNS 解析 $d"
  ip="$(timeout 6 getent ahostsv4 "$d" 2>/dev/null | awk 'NR==1{print $1}' || true)"
  id="4.1"; [[ "$d" == "example.com" ]] && id="4.2"
  if [[ -n "$ip" ]]; then
    result PASS "$id" "主機 DNS 解析 $d" "可正常解析" "$ip"
  else
    result FAIL "$id" "主機 DNS 解析 $d" "可正常解析" "解析失敗（檢查 UFW 是否放行 53/udp）"
  fi
done

if command -v timedatectl >/dev/null 2>&1; then
  sync="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
  if [[ "$sync" == "yes" ]]; then
    result PASS "4.3" "NTP 時間同步" "已同步" "NTPSynchronized=yes"
  else
    result WARN "4.3" "NTP 時間同步" "已同步" "尚未同步（剛開機可能需數分鐘；請確認 123/udp 已放行）"
  fi
else
  result SKIP "4.3" "NTP 時間同步" "—" "找不到 timedatectl"
fi

SSHD_LISTEN="$(ss -Hltn "sport = :${SSH_ADMIN_PORT}" 2>/dev/null || true)"
if [[ -n "$SSHD_LISTEN" ]]; then
  result PASS "4.4" "管理 SSH 監聽狀態" "Port ${SSH_ADMIN_PORT} 監聽中" "監聽中"
else
  result FAIL "4.4" "管理 SSH 監聽狀態" "Port ${SSH_ADMIN_PORT} 監聽中" "沒有程式在監聽"
fi

HP_FIRST="$(awk '{print $1}' <<<"$HONEYPOT_PORTS")"
HP_LISTEN="$(ss -Hltn "sport = :${HP_FIRST}" 2>/dev/null || true)"
if [[ -n "$HP_LISTEN" ]]; then
  result PASS "4.5" "蜜罐埠（${HP_FIRST}）監聽狀態" "監聽中（PROXY Protocol）" "監聽中"
else
  result WARN "4.5" "蜜罐埠（${HP_FIRST}）監聽狀態" "監聽中（PROXY Protocol）" "未監聽，請確認 Cowrie 容器已啟動並發布埠"
fi

#------------------------------------------------------------------------------
# 9. 第 5 章：防火牆規則、鏈優先順序與重啟持久化檢查（關鍵防繞過稽核）
#------------------------------------------------------------------------------
section "【5】防火牆規則、PROXY Protocol 限制、鏈順序與持久化檢查"

if grep -q '^Status: active' <<<"$UFW_STATUS"; then
  result PASS "5.1" "UFW 防火牆狀態" "active" "Status: active"
else
  result FAIL "5.1" "UFW 防火牆狀態" "active" "未啟用！"
fi

DEFLINE="$(grep -i '^Default:' <<<"$UFW_STATUS" || true)"
if grep -Eq 'deny \(incoming\)' <<<"$DEFLINE"; then
  result PASS "5.2" "預設入站政策" "deny（拒絕）" "deny (incoming)"
else
  result FAIL "5.2" "預設入站政策" "deny（拒絕）" "${DEFLINE:-無法讀取}"
fi

if grep -Eq 'deny \(outgoing\)' <<<"$DEFLINE"; then
  result PASS "5.3" "預設出站政策（防跳板）" "deny（拒絕）" "deny (outgoing)"
else
  result FAIL "5.3" "預設出站政策（防跳板）" "deny（拒絕）" "${DEFLINE:-無法讀取}"
fi

FWD_POLICY="$(iptables -w 5 -L FORWARD 2>/dev/null | awk 'NR==1 {print $4}' | tr -d ')' || true)"
if [[ "$FWD_POLICY" == "DROP" ]] || grep -Eq 'deny \(routed\)' <<<"$DEFLINE"; then
  result PASS "5.4" "預設轉送政策（FORWARD）" "DROP" "policy ${FWD_POLICY:-DROP}"
else
  result FAIL "5.4" "預設轉送政策（FORWARD）" "DROP" "policy ${FWD_POLICY:-未知}"
fi

if grep -Eq "^${SSH_ADMIN_PORT}/tcp.*on ${TS_IF}.*ALLOW IN" <<<"$UFW_STATUS"; then
  result PASS "5.5" "管理 SSH 放行規則（Port ${SSH_ADMIN_PORT}）" "僅限 ${TS_IF}" "已限制於 ${TS_IF}"
elif grep -Eq "^${SSH_ADMIN_PORT}/tcp.*ALLOW IN" <<<"$UFW_STATUS"; then
  result WARN "5.5" "管理 SSH 放行規則（Port ${SSH_ADMIN_PORT}）" "僅限 ${TS_IF}" "已放行但未限定 ${TS_IF} 介面"
else
  result FAIL "5.5" "管理 SSH 放行規則（Port ${SSH_ADMIN_PORT}）" "僅限 ${TS_IF}" "找不到！可能造成鎖死"
fi

# 5.6 PROXY Protocol 可信來源防火牆限制檢查
UFW_HP_OPEN="$(grep -E "^${HP_FIRST}/tcp.*ALLOW IN" <<<"$UFW_STATUS" | grep -v "on ${TS_IF}" || true)"
EGRESS4_HP_OPEN="$(iptables -w 5 -S HONEYPOT-EGRESS 2>/dev/null | grep -E "(--dport ${HP_FIRST}|--ctorigdstport ${HP_FIRST}).*-j RETURN" | grep -v -- "-i ${TS_IF}" || true)"
EGRESS6_HP_OPEN="$(ip6tables -w 5 -S HONEYPOT-EGRESS 2>/dev/null | grep -E "(--dport ${HP_FIRST}|--ctorigdstport ${HP_FIRST}).*-j RETURN" | grep -v -- "-i ${TS_IF}" || true)"

if [[ -n "$UFW_HP_OPEN" || -n "$EGRESS4_HP_OPEN" || -n "$EGRESS6_HP_OPEN" ]]; then
  result FAIL "5.6" "PROXY Protocol 可信來源防火牆限制" "僅限 ${TS_IF}（及可信中繼 IP）" "存在未限縮介面的 ${HP_FIRST}/tcp 放行規則；需另行修正 UFW/容器規則"
elif [[ -n "${TRUSTED_PROXY_IPS//[, ]/}" ]]; then
  result PASS "5.6" "PROXY Protocol 可信來源防火牆限制" "僅限可信中繼 IP" "已限制於 ${TS_IF} 來源：${TRUSTED_PROXY_IPS}"
else
  result WARN "5.6" "PROXY Protocol 可信來源防火牆限制" "僅限可信中繼 IP" "已限縮於 ${TS_IF}，但未設定 TRUSTED_PROXY_IPS 限制單一中繼來源 IP"
fi

# 5.7 嚴格檢查 IPv4 FORWARD 鏈中 DOCKER-USER 是否排在 ts-forward 之前
FWD4_RULES="$(iptables -w 5 -S FORWARD 2>/dev/null | grep '^-A FORWARD' || true)"
DU4_POS="$(awk '/-j DOCKER-USER/ {print NR; exit}' <<<"$FWD4_RULES")"
TS4_POS="$(awk '/-j ts-forward/ {print NR; exit}' <<<"$FWD4_RULES")"
if [[ -n "$DU4_POS" && ( -z "$TS4_POS" || "$DU4_POS" -lt "$TS4_POS" ) ]]; then
  result PASS "5.7" "IPv4 FORWARD 鏈順序（DOCKER-USER 優先於 ts-forward）" "DOCKER-USER 在前" "DOCKER-USER 第 ${DU4_POS} 順位（ts-forward 第 ${TS4_POS:-無} 順位）"
else
  result FAIL "5.7" "IPv4 FORWARD 鏈順序（DOCKER-USER 優先於 ts-forward）" "DOCKER-USER 在前" "順序錯誤！DOCKER-USER=${DU4_POS:-無}, ts-forward=${TS4_POS:-無}"
fi

if /usr/local/sbin/honeypot-egress.sh check; then
  result PASS "5.7a" "Cowrie 防火牆規則完整性" "與啟動時一致" "IPv4 / IPv6 已核對"
else
  result FAIL "5.7a" "Cowrie 防火牆規則完整性" "與啟動時一致" "規則或鏈順序已改變"
fi

# 5.8 嚴格檢查 IPv6 FORWARD 鏈中 DOCKER-USER 是否排在 ts-forward 之前
FWD6_RULES="$(ip6tables -w 5 -S FORWARD 2>/dev/null | grep '^-A FORWARD' || true)"
DU6_POS="$(awk '/-j DOCKER-USER/ {print NR; exit}' <<<"$FWD6_RULES")"
TS6_POS="$(awk '/-j ts-forward/ {print NR; exit}' <<<"$FWD6_RULES")"
if [[ -n "$DU6_POS" && ( -z "$TS6_POS" || "$DU6_POS" -lt "$TS6_POS" ) ]]; then
  result PASS "5.8" "IPv6 FORWARD 鏈順序（DOCKER-USER 優先於 ts-forward）" "DOCKER-USER 在前" "DOCKER-USER 第 ${DU6_POS} 順位（ts-forward 第 ${TS6_POS:-無} 順位）"
else
  result FAIL "5.8" "IPv6 FORWARD 鏈順序（DOCKER-USER 優先於 ts-forward）" "DOCKER-USER 在前" "順序錯誤！DOCKER-USER=${DU6_POS:-無}, ts-forward=${TS6_POS:-無}"
fi

# 5.9 檢查 IPv4 & IPv6 DOCKER-USER 第一條是否皆已掛載 HONEYPOT-EGRESS
DU4_FIRST="$(iptables -w 5 -S DOCKER-USER 2>/dev/null | awk '$1=="-A" && $2=="DOCKER-USER" {print $0; exit}' || true)"
DU6_FIRST="$(ip6tables -w 5 -S DOCKER-USER 2>/dev/null | awk '$1=="-A" && $2=="DOCKER-USER" {print $0; exit}' || true)"
if [[ "$DU4_FIRST" == *"-j HONEYPOT-EGRESS"* && "$DU6_FIRST" == *"-j HONEYPOT-EGRESS"* ]]; then
  result PASS "5.9" "IPv4 & IPv6 DOCKER-USER 雙協定出站過濾鏈" "雙協定首位皆已掛載" "IPv4 與 IPv6 HONEYPOT-EGRESS 皆為首位"
else
  result FAIL "5.9" "IPv4 & IPv6 DOCKER-USER 雙協定出站過濾鏈" "雙協定首位皆已掛載" "IPv4=${DU4_FIRST:-無}｜IPv6=${DU6_FIRST:-無}"
fi

# 5.10 檢查重啟持久化服務與順序守護定時器
SVC_EN="$(systemctl is-enabled honeypot-egress.service 2>/dev/null || true)"
TMR_AC="$(systemctl is-active honeypot-egress-guard.timer 2>/dev/null || true)"
if [[ "$SVC_EN" == "enabled" && "$TMR_AC" == "active" ]]; then
  result PASS "5.10" "服務重啟與開機持久化守護" "service=enabled, timer=active" "service=${SVC_EN}, timer=${TMR_AC}"
else
  result FAIL "5.10" "服務重啟與開機持久化守護" "service=enabled, timer=active" "service=${SVC_EN:-無}, timer=${TMR_AC:-無}"
fi

if (( C_READY == 1 )); then
  DELTA=$(( COUNTER_AFTER - COUNTER_BEFORE ))
  if (( DELTA > 0 )); then
    result PASS "5.11" "防火牆實測攔截封包計數器（證據）" "計數增加" "+${DELTA} 個出站/橫向封包被 DROP 攔截"
  else
    result WARN "5.11" "防火牆實測攔截封包計數器（證據）" "計數增加" "無新增計數（容器測試被略過或規則未命中）"
  fi
else
  result SKIP "5.11" "防火牆實測攔截封包計數器（證據）" "計數增加" "未執行容器測試"
fi

echo
printf '%s%s  ▌UFW 規則清單%s\n' "$BOLD" "$B" "$C0"
ufw status numbered 2>&1 | sed 's/^/    /'

echo
printf '%s%s  ▌IPv4 HONEYPOT-EGRESS 鏈（容器流量過濾，含封包計數）%s\n' "$BOLD" "$B" "$C0"
if iptables -w 5 -nvL HONEYPOT-EGRESS --line-numbers >/dev/null 2>&1; then
  iptables -w 5 -nvL HONEYPOT-EGRESS --line-numbers 2>&1 | sed 's/^/    /'
else
  echo "    （鏈不存在）"
fi

echo
printf '%s%s  ▌IPv6 HONEYPOT-EGRESS 鏈（容器流量過濾，含封包計數）%s\n' "$BOLD" "$B" "$C0"
if ip6tables -w 5 -nvL HONEYPOT-EGRESS --line-numbers >/dev/null 2>&1; then
  ip6tables -w 5 -nvL HONEYPOT-EGRESS --line-numbers 2>&1 | sed 's/^/    /'
else
  echo "    （鏈不存在）"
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
elif (( WARN > 0 || SKIP > 0 )); then
  printf '   %s%s ⚠ 結論：尚有未確認項目，查明 WARN/SKIP 後再公開 %s\n' "$BG_Y" "$BOLD" "$C0"
  RC=1
else
  printf '   %s%s ✔ 結論：此腳本檢查已通過；仍須完成私網白名單與重啟的實機驗收 %s\n' "$BG_G" "$BOLD" "$C0"
  RC=0
fi
hr

if [[ -n "$REPORT_FILE" ]]; then
  printf '  %s純文字報告已儲存：%s%s\n' "$GR" "$REPORT_FILE" "$C0"
  sleep 0.5   # 等待 tee/sed 把內容寫入檔案
fi
echo
exit "$RC"
