import json
import time
from pathlib import Path
import pandas as pd
import streamlit as st

# 1. 頁面配置
st.set_page_config(
    page_title="Cowrie 蜜罐威脅分析儀表板",
    layout="wide",
    initial_sidebar_state="expanded"
)

# 2. 注入客製化 CSS（簡潔專業風 SaaS 控制台）
st.markdown("""
    <style>
    .stApp {
        background-color: #f8fafc;
        color: #0f172a;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    .main-header {
        background-color: #ffffff;
        border: 1px solid #e2e8f0;
        border-left: 5px solid #2563eb;
        padding: 16px 24px;
        border-radius: 8px;
        margin-bottom: 24px;
        box-shadow: 0 1px 2px 0 rgba(0, 0, 0, 0.04);
        display: flex;
        align-items: center;
        justify-content: space-between;
    }
    .main-title {
        color: #0f172a;
        font-size: 1.4rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        margin: 0;
    }
    .subtitle {
        color: #64748b;
        font-size: 0.85rem;
        margin-top: 4px;
    }
    .status-badge {
        background-color: #f0fdf4;
        color: #166534;
        padding: 4px 10px;
        border-radius: 6px;
        font-size: 0.8rem;
        font-weight: 600;
        border: 1px solid #bbf7d0;
    }
    div[data-testid="stMetric"] {
        background-color: #ffffff;
        border: 1px solid #e2e8f0;
        border-radius: 8px;
        padding: 14px 18px;
        box-shadow: 0 1px 2px 0 rgba(0, 0, 0, 0.04);
    }
    div[data-testid="stMetric"] label {
        color: #64748b !important;
        font-size: 0.82rem !important;
        font-weight: 600 !important;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    div[data-testid="stMetric"] div[data-testid="stMetricValue"] {
        color: #1e293b !important;
        font-size: 1.75rem !important;
        font-weight: 700 !important;
    }
    .stMarkdown h3 {
        color: #0f172a !important;
        font-size: 1.1rem !important;
        font-weight: 700 !important;
        margin-top: 6px !important;
        margin-bottom: 14px !important;
    }
    button[data-baseweb="tab"] {
        font-size: 0.95rem !important;
        font-weight: 600 !important;
        color: #64748b !important;
    }
    button[aria-selected="true"] {
        color: #2563eb !important;
    }
    </style>
""", unsafe_allow_html=True)

# 3. 側邊欄控制台
with st.sidebar:
    st.markdown("### 控制台設定")
    
    # 自動刷新與手動刷新設定
    auto_refresh = st.toggle("每 5 秒自動刷新", value=True)
    if st.button("立即重新載入日誌", type="primary", use_container_width=True):
        st.rerun()
        
    st.markdown("---")
    
    # Docker 容器內掛載路徑預設為 /logs/cowrie.json
    log_path_input = st.text_input("日誌檔案路徑", value="/logs/cowrie.json")
    top_n = st.slider("排行榜顯示數量", min_value=3, max_value=10, value=5)
    
    st.markdown("---")
    st.caption("專案角色：成員 D (數據工程與視覺化)")
    st.caption("資料來源：Cowrie Honeypot Log")

# 4. 使用 pathlib 讀取日誌（具備純文字雜訊過濾機制）
log_file = Path(log_path_input)
data = []

if not log_file.exists():
    st.error(f"找不到 `{log_file}` 檔案，請確認 Docker Volume 掛載或檔案路徑是否正確。")
    st.stop()

try:
    with log_file.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    data.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
                    
    if not data:
        st.warning(f"檔案 `{log_file}` 中尚未包含有效的 JSON 數據，等待攻擊連線中...")
        if auto_refresh:
            time.sleep(5)
            st.rerun()
        st.stop()
        
    df = pd.DataFrame(data)
except Exception as e:
    st.error(f"解析失敗：{e}")
    st.stop()

# 頂部 Banner
st.markdown("""
    <div class="main-header">
        <div>
            <div class="main-title">Cowrie 蜜罐威脅即時監控儀表板</div>
            <div class="subtitle">即時捕獲入侵行為 / 帳密爆破統計 / 攻擊時序與指令分析</div>
        </div>
        <div>
            <span class="status-badge">系統監控中 (LIVE)</span>
        </div>
    </div>
""", unsafe_allow_html=True)

# 數據計算
total_logs = len(df)
unique_ips = df["src_ip"].nunique() if "src_ip" in df.columns else 0
login_df = df[df["eventid"].str.contains("login", na=False)] if "eventid" in df.columns else pd.DataFrame()
total_logins = len(login_df)
success_logins = len(df[df["eventid"] == "cowrie.login.success"]) if "eventid" in df.columns else 0

# 5. 頂部 KPI 卡片
c1, c2, c3, c4 = st.columns(4)
c1.metric("日誌紀錄總筆數", f"{total_logs:,}")
c2.metric("攻擊來源 IP 數", f"{unique_ips}")
c3.metric("密碼爆破嘗試次數", f"{total_logins}")
c4.metric("成功侵入次數", f"{success_logins}")

st.markdown("<br>", unsafe_allow_html=True)

# 6. 頁籤分類
tab1, tab2, tab3 = st.tabs(["威脅特徵與時序統計", "終端機指令歷程", "原始日誌明細"])

with tab1:
    # 新增：攻擊時序圖 (X軸: 時間, Y軸: 攻擊事件數量)
    st.subheader("攻擊事件時間分佈（時序圖）")
    if "timestamp" in df.columns:
        ts_df = df.copy()
        ts_df["dt"] = pd.to_datetime(ts_df["timestamp"], errors="coerce")
        ts_df = ts_df.dropna(subset=["dt"])
        if not ts_df.empty:
            # 依「分鐘」聚合統計事件數量，讓折線圖清晰好讀
            time_series = ts_df.set_index("dt").resample("1min").size().reset_index(name="攻擊事件數量")
            time_series = time_series.rename(columns={"dt": "時間"})
            st.line_chart(time_series.set_index("時間"), color="#2563eb")
        else:
            st.info("時間格式無法解析，暫無時序數據。")
    
    st.markdown("---")

    # 帳號 Top N 與 密碼 Top N 並列
    col_user, col_pwd = st.columns(2)
    
    with col_user:
        st.subheader(f"嘗試帳號排行 Top {top_n}")
        if "username" in df.columns and not df["username"].dropna().empty:
            user_counts = (
                df[df["username"].notna()]["username"]
                .value_counts()
                .head(top_n)
                .reset_index()
            )
            user_counts.columns = ["帳號", "嘗試次數"]
            st.bar_chart(user_counts.set_index("帳號"), color="#0ea5e9")
        else:
            st.info("尚無登入帳號相關數據")

    with col_pwd:
        st.subheader(f"嘗試密碼排行 Top {top_n}")
        if "password" in df.columns and not df["password"].dropna().empty:
            pwd_counts = (
                df[df["password"].notna()]["password"]
                .value_counts()
                .head(top_n)
                .reset_index()
            )
            pwd_counts.columns = ["密碼", "嘗試次數"]
            st.bar_chart(pwd_counts.set_index("密碼"), color="#2563eb")
        else:
            st.info("尚無登入密碼相關數據")

    st.markdown("---")

    # 攻擊來源 IP 活躍度排名
    st.subheader("攻擊來源 IP 分佈與活躍度排名")
    if "src_ip" in df.columns:
        ip_counts = df["src_ip"].value_counts().reset_index()
        ip_counts.columns = ["來源 IP", "活動次數"]
        st.dataframe(
            ip_counts,
            use_container_width=True,
            hide_index=True,
            column_config={
                "活動次數": st.column_config.ProgressColumn(
                    "活動次數",
                    format="%d",
                    min_value=0,
                    max_value=int(ip_counts["活動次數"].max() if not ip_counts.empty else 10),
                ),
            }
        )

with tab2:
    st.subheader("攻擊者侵入後執行的 Terminal 指令（最新在最上方）")
    if "eventid" in df.columns:
        cmd_df = df[df["eventid"] == "cowrie.command.input"]
        if not cmd_df.empty and "input" in cmd_df.columns:
            cmd_display = cmd_df[["timestamp", "src_ip", "input"]].iloc[::-1].rename(
                columns={
                    "timestamp": "時間 (Timestamp)",
                    "src_ip": "來源 IP",
                    "input": "執行的指令 (Executed Command)"
                }
            )
            st.dataframe(
                cmd_display,
                use_container_width=True,
                hide_index=True,
                column_config={
                    "執行的指令 (Executed Command)": st.column_config.TextColumn(
                        "執行的指令 (Executed Command)",
                        help="攻擊者連入後輸入的 Bash 指令",
                        width="large"
                    )
                }
            )
        else:
            st.info("目前尚未捕獲到指令輸入事件。")

with tab3:
    st.subheader("原始日誌過濾與查詢")
    if "eventid" in df.columns:
        event_types = ["全部 (ALL)"] + list(df["eventid"].unique())
        selected_event = st.selectbox("篩選事件類型 (Event ID)", event_types)
        
        filtered_df = df if selected_event == "全部 (ALL)" else df[df["eventid"] == selected_event]
        st.dataframe(filtered_df.iloc[::-1], use_container_width=True, hide_index=True)

# 7. 自動刷新觸發器（每 5 秒重跑一次讀取最新日誌）
if auto_refresh:
    time.sleep(5)
    st.rerun()