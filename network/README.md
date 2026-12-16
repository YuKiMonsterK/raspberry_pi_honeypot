# Cowrie 私有中繼與防火牆

完成樹莓派私有網路驗收前，AWS Security Group 維持公網入口關閉。只允許 AWS 中繼的 Tailscale IPv4 連樹莓派的 Cowrie 埠，管理 SSH 的授權另由 Tailnet Grants 限制。儀表板使用本機 loopback，可透過管理 SSH 通道存取。

## 日後在樹莓派驗收

1. 從本機主控台或已驗證的 Tailscale 管理連線操作。確認 Docker 使用 iptables 防火牆後端、真實 SSH 監聽 22222，並以實際 AWS 中繼的 Tailscale IPv4 設定白名單：

   ```bash
   sudo env TRUSTED_PROXY_IPS='AWS中繼的Tailscale-IPv4' bash network/setup_firewall.sh
   ```

2. Cowrie 的 `HONEYPOT_BIND_IP` 填**樹莓派**的 Tailscale IPv4。從專案根目錄建立容器，再讓 systemd 驗證規則後啟動：

   ```bash
   cd honeypot
   sudo docker compose --profile sensor create cowrie
   sudo systemctl start honeypot-sensor.service
   ```

   使用 `create` 保留啟動閘門。Cowrie 在 Docker 或系統重啟後維持停止，待管理者確認規則後再啟動。

3. 使用 `sudo bash network/verify_isolation.sh --save` 檢查隔離，並從可信 AWS 中繼和另一台 Tailnet 裝置分別驗證預期的允許、拒絕結果。另驗證 Cowrie 到宿主機、其他容器、區網、Tailnet、外網的連線皆被擋下。重啟 Docker、Tailscale 與主機後再驗證一次。

## 故障處理

套用時先停止舊 Cowrie 並取消 Docker 自動重啟。套用出錯、互動確認逾時或執行 `--rollback` 時，Cowrie 維持停止，再還原更新前的 UFW 設定。現有容器規則留作保護，重新套用完整設定會重建 Cowrie 規則。若 UFW 回滾也失敗，從本機主控台檢查並使用 `/root/firewall-backup-*` 下的備份。

守護服務定期比對規則並在發現變動時停止 Cowrie。兩次檢查間有偵測空窗，變動後應重新套用並確認私有路徑，再啟動 Cowrie。
