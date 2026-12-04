#!/bin/sh
# Builds app/build/DriverGate.app: a native Mac window around the DriverGate page.
# Requires Xcode command-line tools (swiftc) and the Rust wasm32 target.
set -eu
cd "$(dirname "$0")/.."
sh web/build.sh
OUT=app/build/DriverGate.app
WORK=app/build/work
mkdir -p "$OUT/Contents/MacOS" "$OUT/Contents/Resources/site" "$WORK/AppIcon.iconset"
cp app/macos/Info.plist "$OUT/Contents/Info.plist"
cp web/site/index.html web/site/styles.css web/site/i18n.js web/site/app.js web/site/engine.js web/site/examples.js "$OUT/Contents/Resources/site/"
swiftc -O -target arm64-apple-macos13.0 -framework AppKit -framework WebKit \
    app/macos/main.swift -o "$OUT/Contents/MacOS/DriverGate"
swift app/macos/make-icon.swift "$WORK/icon-1024.png"
for s in 16 32 128 256 512; do
  sips -z $s $s "$WORK/icon-1024.png" --out "$WORK/AppIcon.iconset/icon_${s}x${s}.png" >/dev/null
  d=$((s * 2))
  sips -z $d $d "$WORK/icon-1024.png" --out "$WORK/AppIcon.iconset/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$WORK/AppIcon.iconset" -o "$OUT/Contents/Resources/AppIcon.icns"
codesign --force --sign - "$OUT" >/dev/null 2>&1
echo "built $OUT"
