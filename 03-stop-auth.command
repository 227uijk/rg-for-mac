#!/bin/zsh
echo "清理可能残留的认证进程。下面如果出现 Password，是 Mac 本机密码。"
sudo -v || exit 1
# 先优雅下线（让 minieap 发送 EAPOL-Logoff），最多等 2 秒再兜底强杀
sudo killall -INT minieap >/dev/null 2>&1 || true
for _ in 1 2 3 4 5 6 7 8; do
  if ! pgrep -x minieap >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done
sudo killall -KILL minieap >/dev/null 2>&1 || true
sudo pkill -9 mentohust >/dev/null 2>&1 || true
pkill -9 Supplicant >/dev/null 2>&1 || true
echo "已清理 minieap / mentohust / Supplicant。"
read "dummy?按回车关闭窗口..."
