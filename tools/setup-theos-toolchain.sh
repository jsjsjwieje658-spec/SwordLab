#!/usr/bin/env bash
# Provision a Linux iOS cross toolchain, the same way Theos' own installer does:
#
#   $THEOS                      theos build system (with its vendor submodules)
#   $THEOS/toolchain/linux/iphone   prebuilt clang + ld64 + ldid + otool + lipo
#                               from github.com/L1ghtmann/llvm-project
#   $THEOS/sdks/iPhoneOS*.sdk   pruned iPhoneOS SDK from github.com/theos/sdks
#
# The asset names are scraped from the releases pages instead of the GitHub API
# so that no token is required and no rate limit can break the build.
set -euo pipefail

export THEOS="${THEOS:-$HOME/theos}"
ARCH="$(uname -m)"

case "$ARCH" in
	x86_64 | aarch64) ;;
	*)
		echo "!! no prebuilt iOS toolchain for $ARCH" >&2
		exit 2
		;;
esac

if [ ! -f "$THEOS/makefiles/common.mk" ]; then
	echo "==> Cloning Theos into $THEOS"
	git clone --recursive --depth 1 https://github.com/theos/theos "$THEOS"
fi

if [ ! -x "$THEOS/toolchain/linux/iphone/bin/clang" ]; then
	echo "==> Installing the iOS toolchain for $ARCH"
	mkdir -p "$THEOS/toolchain"
	curl -fL --retry 3 \
		"https://github.com/L1ghtmann/llvm-project/releases/latest/download/iOSToolchain-$ARCH.tar.xz" \
		| tar -xJ -C "$THEOS/toolchain"
fi

if ! ls "$THEOS"/sdks/iPhoneOS*.sdk >/dev/null 2>&1; then
	echo "==> Installing the newest iPhoneOS SDK"
	mkdir -p "$THEOS/sdks"
	tag="$(curl -sI https://github.com/theos/sdks/releases/latest \
		| sed -n 's/^[Ll]ocation: .*\/tag\///p' | tr -d '\r\n')"
	[ -n "$tag" ] || { echo "!! could not resolve the theos/sdks latest tag" >&2; exit 3; }
	sdk="$(curl -sL "https://github.com/theos/sdks/releases/expanded_assets/$tag" \
		| grep -o 'iPhoneOS[0-9][0-9.]*\.sdk\.tar\.xz' | sort -uV | tail -1)"
	[ -n "$sdk" ] || { echo "!! could not find an iPhoneOS SDK asset" >&2; exit 4; }
	curl -fL --retry 3 "https://github.com/theos/sdks/releases/latest/download/$sdk" \
		| tar -xJ -C "$THEOS/sdks"
	echo "    installed $sdk"
fi

echo "==> Toolchain ready"
"$THEOS/toolchain/linux/iphone/bin/clang" --version | head -1
ls -d "$THEOS"/sdks/iPhoneOS*.sdk
for t in clang ld ldid lipo otool install_name_tool; do
	test -x "$THEOS/toolchain/linux/iphone/bin/$t" \
		|| { echo "!! missing $t in the toolchain" >&2; exit 5; }
done
echo "TOOLCHAIN_OK"
