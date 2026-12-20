#!/bin/zsh
# Checks the bundle build.sh produced and runs helper unit tests: run after ./build.sh.
set -euo pipefail

TESTS_DIR="${0:A:h}"
APP_SRC="${TESTS_DIR:h}"
BASE="${APP_SRC:h}"
APP="$BASE/RG For Mac.app"
PLIST="$APP/Contents/Info.plist"
GUI="$APP/Contents/MacOS/RGForMac"
MINIEAP="$APP/Contents/Resources/minieap"

fail() { echo "FAIL: $*" >&2; exit 1; }

[ -d "$APP" ] || fail "找不到 $APP，先运行 build.sh"
/usr/bin/plutil -lint "$PLIST" >/dev/null || fail "Info.plist 格式错误"
[ "$(/usr/libexec/PlistBuddy -c 'Print :LSUIElement' "$PLIST")" = "true" ] || fail "LSUIElement 应为 true（只在菜单栏显示）"

for bin in "$GUI" "$MINIEAP"; do
  [ -x "$bin" ] || fail "$bin 不可执行"
  archs="$(/usr/bin/lipo -archs "$bin")"
  for arch in arm64 x86_64; do
    [[ " $archs " == *" $arch "* ]] || fail "$bin 缺少 $arch（实际：$archs）"
  done
done

/usr/bin/codesign --verify --deep --strict "$APP" || fail "签名校验失败"
help_text="$("$MINIEAP" -h 2>&1)" || fail "minieap -h 运行失败"
[[ "$help_text" == *"--password-env"* ]] || fail "minieap 不支持 --password-env"
[[ "$help_text" == *"--logoff-first"* ]] || fail "minieap 不支持 --logoff-first"

# Run Objective-C unit tests for AdminRunner & NetworkHelper
TEST_BIN="$TESTS_DIR/test_app_helpers"
trap '/bin/rm -f "$TEST_BIN"' EXIT
/usr/bin/clang \
  "$TESTS_DIR/test_app_helpers.m" \
  "$APP_SRC/AdminRunner.m" \
  "$APP_SRC/NetworkHelper.m" \
  -fobjc-arc \
  -Wall -Wextra -Werror=implicit-function-declaration \
  -framework Foundation \
  -framework Security \
  -framework SystemConfiguration \
  -o "$TEST_BIN"
"$TEST_BIN"

echo "OK"
