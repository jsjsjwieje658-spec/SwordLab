#!/usr/bin/env bash
# Build SwordLab on Linux with Theos + the prebuilt iOS toolchain, then assemble
# an IPA the same way the Xcode path does:
#
#   Payload/SwordLab.app/SwordLab                  (arm64, ad-hoc signed)
#   Payload/SwordLab.app/Frameworks/DarkSword.framework/DarkSword
#   Payload/SwordLab.app/Frameworks/ClearSword.framework/ClearSword
#   Payload/SwordLab.app/Info.plist                (placeholders resolved)
#
# project.yml remains the Xcode path for macOS users; this script is the CI path.
set -euo pipefail

: "${THEOS:?set THEOS to the Theos install directory}"
TC="$THEOS/toolchain/linux/iphone/bin"
ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$ROOT/build}"
APP_ID="com.sword.exploit"

export PATH="$TC:$PATH"
export THEOS

echo "==> Building exploit frameworks and the app"
make -C "$ROOT/Exploits/DarkSword"
make -C "$ROOT/Exploits/ClearSword"
make -C "$ROOT/App"

APP_SRC="$ROOT/App/.theos/obj/debug/SwordLab.app/SwordLab"
FW_DARK="$ROOT/Exploits/DarkSword/.theos/obj/debug/DarkSword.framework"
FW_CLEAR="$ROOT/Exploits/ClearSword/.theos/obj/debug/ClearSword.framework"

for f in "$APP_SRC" "$FW_DARK/DarkSword" "$FW_CLEAR/ClearSword"; do
	if [ ! -f "$f" ]; then
		echo "!! missing build product: $f" >&2
		exit 1
	fi
done

STAGE="$OUT/Payload/SwordLab.app"
rm -rf "$OUT/Payload" "$OUT/SwordLab-unsigned.ipa"
mkdir -p "$STAGE/Frameworks"

echo "==> Assembling $STAGE"
install -m 755 "$APP_SRC" "$STAGE/SwordLab"
cp -R "$FW_DARK" "$STAGE/Frameworks/"
cp -R "$FW_CLEAR" "$STAGE/Frameworks/"

# The Xcode build resolves $(...) placeholders in the plists; Theos does not, so
# do the same substitution here and keep one source of truth in the repo.
substitute() {
	sed -e "s|\$(EXECUTABLE_NAME)|$2|g" \
		-e "s|\$(PRODUCT_BUNDLE_IDENTIFIER)|$3|g" \
		-e "s|\$(PRODUCT_NAME)|$2|g" \
		"$1" > "$4"
}
substitute "$ROOT/App/Info.plist" SwordLab "$APP_ID" "$STAGE/Info.plist"
substitute "$ROOT/Exploits/DarkSword/Info.plist" DarkSword com.sword.DarkSword \
	"$STAGE/Frameworks/DarkSword.framework/Info.plist"
substitute "$ROOT/Exploits/ClearSword/Info.plist" ClearSword com.sword.ClearSword \
	"$STAGE/Frameworks/ClearSword.framework/Info.plist"

# A dlopen()ed module whose LC_ID_DYLIB is an @rpath path needs the loader to
# carry the rpath; add it if the linker did not.
if ! otool -l "$STAGE/SwordLab" | grep -q LC_RPATH; then
	install_name_tool -add_rpath @executable_path/Frameworks "$STAGE/SwordLab"
fi

echo "==> Ad-hoc signing with ldid"
# The frameworks first: signing an outer bundle does not cover embedded ones.
ldid -S "$STAGE/Frameworks/DarkSword.framework/DarkSword"
ldid -S "$STAGE/Frameworks/ClearSword.framework/ClearSword"
ldid -S"$ROOT/App/SwordLab.entitlements" "$STAGE/SwordLab"

echo "==> Packaging"
(
	cd "$OUT"
	zip -qry SwordLab-unsigned.ipa Payload
)
ls -lh "$OUT/SwordLab-unsigned.ipa"

echo "==> Verifying"
otool -l "$STAGE/SwordLab" | grep -A2 LC_LOAD_DYLIB | grep -c "UIKit" >/dev/null && echo "   links UIKit"
for b in "$STAGE/SwordLab" "$STAGE/Frameworks/DarkSword.framework/DarkSword" \
	"$STAGE/Frameworks/ClearSword.framework/ClearSword"; do
	printf "   %-64s %s\n" "${b#$OUT/}" "$("$TC/lipo" -info "$b" 2>&1 | sed 's/.*architecture: //')"
	if otool -l "$b" | grep -q LC_CODE_SIGNATURE; then echo "      signed (adhoc)"; else echo "      NOT SIGNED"; fi
done
echo "BUILD_OK $OUT/SwordLab-unsigned.ipa"
