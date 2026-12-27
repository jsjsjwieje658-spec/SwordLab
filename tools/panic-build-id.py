#!/usr/bin/env python3
"""Identify which build produced a kernel panic log, and what it was running.

Exit codes: 0 always (informational).

A panic cannot say which IPA ran, and guessing costs a device reboot. Every
Mach-O carries an LC_UUID, a panic log lists the UUID of each image loaded by the
panicking process, and re-signing does not change the UUID, so the two can be
matched exactly.

  python3 tools/panic-build-id.py panic-full-*.ips [artifact.ipa ...]

With no IPA arguments it prints the UUIDs of the images the panicking process had
mapped; pass the candidate IPAs (or their extracted Payload) to match them.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

OTOOL = None


def find_otool():
    for name in ("otool",):
        found = subprocess.run(["which", name], capture_output=True, text=True).stdout.strip()
        if found:
            return found
    theos = os.environ.get("THEOS", str(Path.home() / "theos"))
    for candidate in (f"{theos}/toolchain/linux/iphone/bin/otool",
                      "/usr/bin/otool", "/usr/local/bin/otool"):
        if os.path.exists(candidate):
            return candidate
    return None


def panic_images(path: Path):
    raw = path.read_text(errors="replace")
    head, body = raw.split("\n", 1)
    payload = json.loads(body)
    text = payload.get("panicString", "")
    match = re.search(r"pid (\d+): (\S+)", text)
    images = payload.get("binaryImages", [])
    if not match:
        return None, None, []
    pid, name = match.groups()
    proc = payload.get("processByPid", {}).get(pid, {})
    seen = []
    for thread in proc.get("threadById", {}).values():
        for module, _offset in thread.get("userFrames") or []:
            if module < len(images) and images[module][0] != "0" * 8 + "-0000-0000-0000-000000000000":
                uuid, load, _flags = images[module]
                seen.append((uuid.upper(), load, module))
    return pid, name, sorted(set(seen))


def text_symbols(binary):
    """Sorted (address, name) pairs from nm -n, or an empty list."""
    result = subprocess.run([OTOOL.replace("otool", "nm"), "-n", binary],
                            capture_output=True, text=True)
    symbols = []
    for line in result.stdout.splitlines():
        match = re.match(r"([0-9a-f]+)\s+[tT]\s+(\S+)", line)
        if match:
            symbols.append((int(match.group(1), 16), match.group(2)))
    return symbols


def symbolize(symbols, offset):
    """Function containing a module offset, the way lldb would print it."""
    best = None
    for addr, name in symbols:
        if addr <= offset:
            best = (addr, name)
        elif best:
            break
    return f"{best[1].lstrip('_')}+0x{offset - best[0]:x}" if best else f"0x{offset:x}"


def ipa_uuids(path: Path):
    global OTOOL
    if OTOOL is None:
        OTOOL = find_otool()
        if OTOOL is None:
            return {}
    out = {}
    if path.suffix.lower() == ".ipa" or zipfile.is_zipfile(path):
        workdir = tempfile.mkdtemp()
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            if any(n.endswith(".ipa") for n in names):  # CI artifact wrapping an IPA
                inner = [n for n in names if n.endswith(".ipa")][0]
                zf.extract(inner, workdir)
                return ipa_uuids(Path(workdir) / inner)
            zf.extractall(workdir)
        path = Path(workdir)
    for binary in sorted(path.rglob("*")):
        if not binary.is_file() or binary.suffix:
            continue
        if "/Payload/" not in str(binary) and "Payload" not in binary.parts:
            continue
        try:
            listing = subprocess.run(
                [OTOOL, "-l", str(binary)], capture_output=True, text=True
            ).stdout
        except (FileNotFoundError, OSError):
            print("otool not found; install the Theos toolchain or set THEOS", file=sys.stderr)
            return {}
        match = re.search(r"LC_UUID\s+.*?uuid (\S+)", listing, re.S)
        if match:
            out[match.group(1).upper()] = str(binary)
    return out


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    panics, candidates = [], []
    for arg in argv[1:]:
        if arg.startswith('-'):
            # No flags are defined; treat an unrecognised option as a mistake in the
            # invocation rather than as a panic file, which used to raise FileNotFoundError
            # after the report for the first file had already printed.
            print(f"ignoring unsupported argument {arg!r}")
            continue
        path = Path(arg)
        if not path.exists():
            print(f"ignoring nonexistent path {arg!r}")
            continue
        if path.is_dir() or zipfile.is_zipfile(path):
            candidates.append(path)
        else:
            panics.append(path)
    table = {}
    symbols = {}
    for candidate in candidates:
        for uuid, where in ipa_uuids(candidate).items():
            table[uuid] = f"{candidate.name}:{where}"
            if where not in symbols:
                symbols[where] = text_symbols(where)
    for panic in panics:
        pid, name, images = panic_images(panic)
        print(f"== {panic.name}: panicked process {name} (pid {pid})")
        for uuid, load, module in images:
            hit = table.get(uuid)
            print(f"   image[{module}] {uuid} load={load:#x} -> {hit or 'no candidate matched'}")
        # Kernel frames are identical across these panics, so the userland frames
        # are the only ones that say which of our functions ran. Resolve them.
        raw = panic.read_text(errors="replace")
        body = json.loads(raw.split("\n", 1)[1])
        all_images = body.get("binaryImages", [])
        proc = body.get("processByPid", {}).get(pid, {})
        for tid, thread in proc.get("threadById", {}).items():
            frames = thread.get("userFrames") or []
            named = []
            for module, offset in frames:
                if module >= len(all_images):
                    continue
                uuid = all_images[module][0].upper()
                where = table.get(uuid)
                if not where or ":" not in where:
                    continue
                named.append(symbolize(symbols.get(where.split(":", 1)[1], []), offset))
            if len(named) > 3:
                print(f"   thread {tid} call chain (outer -> inner):")
                for entry in list(reversed(named))[:16]:
                    print(f"     {entry}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
