# Raspberry Pi IoT Honeypot

基於 Raspberry Pi 的物聯網 SSH 蜜罐系統，結合 AWS EC2、Tailscale、HAProxy、Docker 與 Cowrie，實現跨網路的攻擊行為捕獲與視覺化分析。

## 專案目的

- 模擬具有 SSH 服務的物聯網設備
- 捕獲登入嘗試與攻擊者操作行為
- 解決 NAT 環境下無法直接接受外部連線的問題
- 保留經過代理伺服器的原始來源 IP
- 防止蜜罐成為攻擊其他設備的跳板
- 透過儀表板呈現攻擊行為與統計資訊

## 系統架構

```mermaid
flowchart TD
    A[Internet] -. 尚未開放 .-> B
    T[Private Test Client] --> B

    subgraph AWS EC2
        B[HAProxy TCP Proxy]
        B --> C[HAProxy Log]
    end

    B -->|PROXY Protocol over Tailscale| D

    subgraph Raspberry Pi
        D[Firewall]
        D --> E[Docker]
        E --> F[Cowrie SSH Honeypot]
        F --> G[cowrie.json]
        G -.-> H[Streamlit Dashboard]
    end
```

## 技術選型

| 技術 | 用途 |
|---|---|
| Raspberry Pi | 蜜罐實體運行平台 |
| AWS EC2 | 公網中繼站 |
| cloud-init | 雲端主機自動化初始化 |
| Tailscale | 跨 NAT 加密網路連線 |
| HAProxy | Layer 4 TCP 流量代理 |
| PROXY Protocol | 保留原始連線來源 IP |
| Docker Compose | 容器部署與管理 |
| Cowrie | SSH 蜜罐與攻擊行為記錄 |
| iptables / UFW | 網路安全隔離 |
| systemd | 服務啟動依賴與自動恢復 |
| Streamlit | 攻擊資料視覺化 |

## 系統運作原理

### 跨網路連線

由於 Raspberry Pi 可能位於 NAT 或 CGNAT 環境，
因此使用 AWS EC2 作為外部網路入口，
並透過 Tailscale 建立加密的私有網路通道。

HAProxy 接收 TCP 連線後，將流量轉發至 Raspberry Pi 上的 Cowrie。

### 原始來源 IP 保留

一般 TCP Proxy 會建立新的後端 TCP 連線，
導致 Cowrie 無法直接取得原始用戶端 IP。

本專案使用 HAProxy PROXY Protocol，
在 TCP 資料流前附加原始連線資訊，
由 Cowrie 解析並記錄至 JSON 日誌。

已透過私有網路端到端測試，
確認 Cowrie 能正確記錄用戶端的原始來源 IP。

### 日誌持久化

透過 Docker Bind Mount 將 Cowrie 日誌保存於宿主機，
避免容器重新建立時遺失攻擊紀錄。

正式日誌路徑：

```text
honeypot/logs/cowrie.json
```

### 服務自動恢復

AWS EC2 與 Raspberry Pi 均使用 systemd 管理服務啟動順序。

透過 Tailscale IP 就緒檢查，
避免服務因虛擬網路介面尚未完成初始化而啟動失敗。

兩台主機均已完成重新開機及服務恢復測試。

## 安全設計

- 真實管理 SSH 與蜜罐 SSH 使用不同連接埠
- 使用 AWS Security Group 限制外部存取
- 使用 Tailscale Grants 實施最小權限控制
- Cowrie 僅發布至指定的 Tailscale IPv4 位址
- 限制 Tailnet 內可存取 PROXY Protocol 端點的設備
- 固定 Cowrie Docker Image Digest
- 使用唯讀方式掛載 Cowrie 設定檔
- 使用防火牆限制容器網路存取

### 已知安全問題

目前已發現 Tailscale 與 Docker 防火牆規則順序可能影響容器出站隔離，
仍須進一步修正及驗收。

宿主機及其他網路路徑的可信代理限制也尚未完整驗證。

完整安全驗收通過前，不開放公網蜜罐入口。

## 開發進度

- [x] Raspberry Pi 基礎環境
- [x] Cowrie 容器部署
- [x] JSON 日誌持久化
- [x] AWS EC2 中繼站建置
- [x] cloud-init 自動化初始化
- [x] Tailscale 跨網路連線
- [x] Tailscale 最小權限控制
- [x] HAProxy 私有 TCP 中繼
- [x] PROXY Protocol 整合
- [x] 原始來源 IP 保留驗證
- [x] AWS EC2 開機自動恢復
- [x] Raspberry Pi 開機自動恢復
- [ ] 防火牆完整安全驗收
- [ ] Streamlit 儀表板部署與整合
- [ ] 公網蜜罐入口開放
- [ ] 真實攻擊資料蒐集
- [ ] 完整部署文件

## 常用管理指令

### 查看 Cowrie 容器

```bash
cd honeypot
docker compose ps
```

### 查看容器運行日誌

```bash
docker logs --tail 50 cowrie
```

### 即時查看攻擊紀錄

```bash
tail -F ~/raspberry_pi_honeypot/honeypot/logs/cowrie.json
```

### 查看 Raspberry Pi 蜜罐服務

```bash
systemctl status cowrie
```

### 查看 AWS 中繼服務

```bash
systemctl status haproxy
```

### 查看 Tailscale 網路狀態

```bash
tailscale status
```

## 專案分工

| 成員 | 負責項目 |
|---|---|
| A | 系統環境、雲端中繼、部署整合 |
| B | 防火牆與安全隔離 |
| C | Cowrie 蜜罐配置 |
| D | Streamlit 儀表板與資料視覺化 |
| E | 系統測試與專題報告 |

## 使用聲明

本專案僅供資訊安全教育、蜜罐研究及受控實驗使用。
