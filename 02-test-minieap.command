#!/bin/zsh
set -u

LAB_DIR="${0:A:h}"
LOG_DIR="$LAB_DIR/logs"
CAP_DIR="$LAB_DIR/captures"
IFACE="${1:-en6}"
USERNAME="${CAMPUS_USERNAME:-your_student_id}" # 换成你自己的校园网账号，或用环境变量 CAMPUS_USERNAME 传入
STAMP="$(date '+%Y%m%d-%H%M%S')"
LOG_FILE="$LOG_DIR/minieap-$STAMP.log"
CAP_FILE="$CAP_DIR/minieap-$STAMP.pcap"
TCPDUMP_PID=""

MINIEAP=""
for candidate in \
  "$LAB_DIR/minieap-src/minieap" \
  "$LAB_DIR/RG For Mac.app/Contents/Resources/minieap" \
  "$LAB_DIR/minieap"; do
  if [ -x "$candidate" ]; then
    MINIEAP="$candidate"
    break
  fi
done

cleanup() {
  if [ -n "${TCPDUMP_PID:-}" ]; then
    sudo kill -INT "$TCPDUMP_PID" >/dev/null 2>&1 || true
    wait "$TCPDUMP_PID" >/dev/null 2>&1 || true
    TCPDUMP_PID=""
  fi
}
trap cleanup EXIT INT TERM

mkdir -p "$LOG_DIR" "$CAP_DIR"

if ! ifconfig "$IFACE" >/dev/null 2>&1; then
  IFACE="$(route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}')"
fi

if [ -z "${IFACE:-}" ]; then
  echo "找不到网卡。请插好网线后重新运行。"
  exit 1
fi

if [ -z "$MINIEAP" ]; then
  echo "找不到 MiniEAP 可执行文件。请先运行 ./RGForMacApp/build.sh 或 make -C minieap-src。"
  exit 1
fi

echo "=== MiniEAP 认证测试 ==="
echo "程序: $MINIEAP"
echo "网卡: $IFACE"
echo "日志: $LOG_FILE"
echo "抓包: $CAP_FILE"
echo
echo "这一步用于生成测试样本，方便和官方锐捷成功包对比。"
echo "如果下面出现 Password，是 Mac 本机密码。校园网密码会单独提示，输入时不会显示。"
echo
read -s "CAMPUS_PASSWORD?请输入校园网密码: "
echo

sudo -v || exit 1

# 先优雅发 SIGINT 让旧 minieap 发 EAPOL-Logoff，最多等 2 秒再兜底强杀
sudo killall -INT minieap >/dev/null 2>&1 || true
for _ in 1 2 3 4 5 6 7 8; do
  if ! pgrep -x minieap >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done
sudo killall -KILL minieap >/dev/null 2>&1 || true
sudo pkill -9 mentohust >/dev/null 2>&1 || true

sudo tcpdump -i "$IFACE" -s 0 -w "$CAP_FILE" 'ether proto 0x888e' &
TCPDUMP_PID=$!
sleep 2

{
  echo "time=$(date '+%F %T')"
  echo "iface=$IFACE"
  echo "cmd=$MINIEAP --if-impl libpcap --module rjv3 -u $USERNAME --password-env MINIEAP_PASSWORD -n $IFACE -a 1 -d 0 --heartbeat 30 --conf-file /dev/null"
  echo
  # 密码走环境变量，不放进命令行参数（否则 ps 能看到）
  MINIEAP_PASSWORD="$CAMPUS_PASSWORD" sudo --preserve-env=MINIEAP_PASSWORD "$MINIEAP" --if-impl libpcap --module rjv3 \
    -u "$USERNAME" --password-env MINIEAP_PASSWORD -n "$IFACE" \
    -a 1 -d 0 --heartbeat 30 --conf-file /dev/null
  echo
  echo "exit_status=$?"
} 2>&1 | tee "$LOG_FILE"

cleanup

echo
echo "MiniEAP 测试结束。"
echo "日志: $LOG_FILE"
echo "抓包: $CAP_FILE"
read "dummy?按回车关闭窗口..."
