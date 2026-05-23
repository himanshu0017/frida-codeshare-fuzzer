#!/usr/bin/env python3
"""
Frida Codeshare Fuzzer — iOS Jailbreak Bypass Edition

Browse, pick, and fire community Frida scripts from codeshare.frida.re
against a target iOS app on your USB device. Useful when you want to try
several bypasses quickly to see which one defeats a given app's protections.

Usage:
  python3 fuzzer.py                                # interactive menu
  python3 fuzzer.py --target com.example.app       # set target up-front
  python3 fuzzer.py --list                         # just list scripts
  python3 fuzzer.py --cat jb_bypass --fire-all     # try every JB bypass in turn

Index file: ./codeshare_index.json
"""
import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request
import urllib.error
from pathlib import Path

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")  # strip color codes for dedupe

import frida  # python binding; provided by frida-tools / pip install frida

# ---------- constants ----------
SCRIPT_DIR = Path(__file__).resolve().parent
INDEX_FILE = SCRIPT_DIR / "codeshare_index.json"
CACHE_DIR  = Path.home() / ".cache" / "frida_fuzzer"
WORKING_LOG = "/tmp/frida_codeshare_working.txt"
DEFAULT_TARGET = "com.apple.calculator"   # safe default; override with --target
DEFAULT_HOLD_SECONDS = 60       # how long each script runs before we move on
CODESHARE_API = "https://codeshare.frida.re/api/project/{user}/{name}/"

CATEGORIES = {
    "jb_bypass":  "Jailbreak detection bypass",
    "biometric":  "Biometric (Touch/Face ID) bypass",
    "ssl":        "SSL pinning / proxy bypass",
    "jb_recon":   "Jailbreak detection recon (not a bypass)",
}

# ---------- colors (optional, falls back gracefully) ----------
def supports_color():
    return sys.stdout.isatty() and os.environ.get("TERM") != "dumb"

C = type("C", (), {})()
if supports_color():
    C.RESET, C.DIM, C.BOLD = "\033[0m", "\033[2m", "\033[1m"
    C.RED, C.GREEN, C.YELLOW = "\033[31m", "\033[32m", "\033[33m"
    C.BLUE, C.CYAN, C.MAGENTA = "\033[34m", "\033[36m", "\033[35m"
else:
    C.RESET = C.DIM = C.BOLD = ""
    C.RED = C.GREEN = C.YELLOW = ""
    C.BLUE = C.CYAN = C.MAGENTA = ""


# ---------- index helpers ----------
def load_index():
    if not INDEX_FILE.exists():
        sys.exit(f"index file missing: {INDEX_FILE}")
    return json.loads(INDEX_FILE.read_text())["scripts"]

def filter_by_cat(scripts, cat):
    return [s for s in scripts if s.get("cat") == cat]


# ---------- pretty printers ----------
def banner():
    print(f"{C.BOLD}{C.CYAN}")
    print("┌────────────────────────────────────────────────────────┐")
    print("│  Frida Codeshare Fuzzer — iOS Bypass Edition           │")
    print("│  Browse, pick, and fire community Frida scripts.       │")
    print("└────────────────────────────────────────────────────────┘")
    print(f"{C.RESET}")

def list_scripts(scripts, cat=None):
    if cat:
        scripts = filter_by_cat(scripts, cat)
    print(f"{C.BOLD}{len(scripts)} scripts"
          f"{(' in category ' + C.YELLOW + cat + C.RESET + C.BOLD) if cat else ''}:{C.RESET}\n")
    for i, s in enumerate(scripts, 1):
        cat_label = f"[{s['cat']}]"
        print(f"  {C.CYAN}{i:>3}.{C.RESET} {C.BOLD}{s['title']}{C.RESET}  {C.DIM}{cat_label}{C.RESET}")
        print(f"        {C.DIM}{s['slug']}{C.RESET}")
        print(f"        {s['desc']}")
        print()


# ---------- codeshare downloader ----------
def codeshare_id(slug):
    """`@author/project` -> `author/project` (no leading @)."""
    return slug.lstrip("@")

def fetch_codeshare(slug, cache=True):
    """Download a codeshare script's JS source. Cached on disk."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    user, name = codeshare_id(slug).split("/", 1)
    cache_file = CACHE_DIR / f"{user}__{name}.js"
    if cache and cache_file.exists():
        return cache_file.read_text(errors="replace")

    url = CODESHARE_API.format(user=user, name=name)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "frida-fuzzer/1.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.HTTPError, urllib.error.URLError, json.JSONDecodeError) as e:
        raise RuntimeError(f"codeshare fetch failed for {slug}: {e}")

    source = data.get("source")
    if not source:
        raise RuntimeError(f"codeshare returned no source for {slug}")
    cache_file.write_text(source)
    return source


# ---------- Frida-17 compat shim ----------
# Many codeshare scripts predate Frida 17 and assume:
#   - ObjC / Java are globals
#   - Module.enumerateSymbolsSync / .findBaseAddress / static .findExportByName exist
# We polyfill all of the above transparently:
#   1. Always prepend frida16_compat.js (pure JS, no imports needed).
#   2. If the script uses ObjC. or Java., import the bridge too — that path
#      requires frida-compile to bundle properly.

BRIDGE_PROJECT_DIR = Path("/tmp/frida15five")            # has node_modules/frida-*-bridge
SHIM_WORKSPACE = BRIDGE_PROJECT_DIR / "_shim_workspace"  # MUST live inside the project root
COMPAT_PREAMBLE = (SCRIPT_DIR / "frida16_compat.js").read_text() if (SCRIPT_DIR / "frida16_compat.js").exists() else ""

def needs_objc_shim(src):
    return ("ObjC." in src) and ("frida-objc-bridge" not in src)

def needs_java_shim(src):
    return ("Java." in src) and ("frida-java-bridge" not in src)

def shim_and_compile(slug, source):
    """Return (final_js, mode) where mode is 'raw' | 'polyfill' | 'compiled' | 'compile_failed'."""
    objc = needs_objc_shim(source)
    java = needs_java_shim(source)

    # Fast path: no bridge needed. Just prepend the static-API polyfill.
    if not (objc or java):
        if COMPAT_PREAMBLE:
            return COMPAT_PREAMBLE + "\n" + source, "polyfill"
        return source, "raw"

    # Bridge needed — must go through frida-compile so imports resolve.
    if shutil.which("frida-compile") is None:
        print(f"  {C.YELLOW}⚠ frida-compile not on PATH; running with partial shim only{C.RESET}")
        return (COMPAT_PREAMBLE + "\n" + source if COMPAT_PREAMBLE else source), "compile_failed"

    preamble_imports = []
    if objc: preamble_imports.append("import ObjC from 'frida-objc-bridge'; globalThis.ObjC = ObjC;")
    if java: preamble_imports.append("import Java from 'frida-java-bridge'; globalThis.Java = Java;")
    wrapped = "\n".join(preamble_imports) + "\n\n" + COMPAT_PREAMBLE + "\n\n" + source

    # frida-compile insists that the entrypoint lives inside the project root,
    # so we write the .shimmed.js file into the project workspace, not into ~/.cache.
    SHIM_WORKSPACE.mkdir(parents=True, exist_ok=True)
    user, name = codeshare_id(slug).split("/", 1)
    src_file = SHIM_WORKSPACE / f"{user}__{name}.shimmed.js"
    out_file = CACHE_DIR / f"{user}__{name}.compiled.js"
    src_file.write_text(wrapped)

    res = subprocess.run(
        ["frida-compile", str(src_file), "-o", str(out_file)],
        cwd=BRIDGE_PROJECT_DIR,
        capture_output=True, text=True
    )
    if res.returncode != 0:
        err = (res.stderr.strip() or res.stdout.strip())[:400] or "(no output)"
        print(f"  {C.YELLOW}⚠ frida-compile failed:{C.RESET} {C.DIM}{err}{C.RESET}")
        print(f"  {C.DIM}running with polyfill only — ObjC.* calls will likely throw.{C.RESET}")
        return (COMPAT_PREAMBLE + "\n" + source if COMPAT_PREAMBLE else source), "compile_failed"
    return out_file.read_text(), "compiled"


# ---------- frida runner (Python binding, no REPL) ----------
def run_script(slug, target, hold):
    """Spawn, inject codeshare script, hold, kill. No interactive REPL."""
    print(f"\n{C.GREEN}▶ launching{C.RESET}  {C.BOLD}{slug}{C.RESET}")
    print(f"  {C.DIM}target: {target}    hold: {hold}s    (Ctrl-C to stop early){C.RESET}")

    # 1. download the script source, then apply Frida-17 shim if needed
    try:
        raw = fetch_codeshare(slug)
        source, mode = shim_and_compile(slug, raw)
        if mode == "compiled":
            print(f"  {C.DIM}↳ shimmed (bridge + polyfill, via frida-compile){C.RESET}")
        elif mode == "polyfill":
            print(f"  {C.DIM}↳ polyfill prepended (no bridge needed){C.RESET}")
        elif mode == "compile_failed":
            pass  # the shim_and_compile fn already printed the failure reason
        # mode == "raw" → silent
    except RuntimeError as e:
        print(f"  {C.RED}✗ {e}{C.RESET}\n")
        return False

    # 2. spawn + attach + load + resume
    device = frida.get_usb_device(timeout=5)
    try: device.kill(target)
    except frida.ProcessNotFoundError: pass
    except Exception: pass
    time.sleep(0.5)

    pid = session = script = None
    script_errored = [False]
    # Dedupe identical errors / sends / console.logs so a hooked-in-a-loop
    # function doesn't flood the terminal with the same message thousands of times.
    seen_errors = {}    # description -> count
    seen_sends  = {}    # repr(payload) -> count
    seen_logs   = {}    # log line -> count
    DEDUPE_LIMIT = 3    # show first N occurrences of any unique message

    try:
        pid = device.spawn([target])
        session = device.attach(pid)
        script = session.create_script(source)

        def on_message(msg, data):
            mtype = msg.get("type")
            if mtype == "error":
                script_errored[0] = True
                desc = msg.get("description") or str(msg)
                seen_errors[desc] = seen_errors.get(desc, 0) + 1
                if seen_errors[desc] == 1:
                    print(f"  {C.RED}script error:{C.RESET} {desc}")
            elif mtype == "send":
                p = msg.get("payload")
                key = repr(p)[:200]
                seen_sends[key] = seen_sends.get(key, 0) + 1
                n = seen_sends[key]
                if n <= DEDUPE_LIMIT:
                    suffix = "" if n == 1 else f" {C.DIM}(×{n}){C.RESET}"
                    print(f"  {C.CYAN}→{C.RESET} {p}{suffix}")
                elif n == DEDUPE_LIMIT + 1:
                    print(f"  {C.DIM}… suppressing further repeats of this message{C.RESET}")
            elif mtype == "log":
                # console.log / console.warn from the script
                line = str(msg.get("payload") or "").rstrip()
                if not line: return
                seen_logs[line] = seen_logs.get(line, 0) + 1
                n = seen_logs[line]
                if n <= DEDUPE_LIMIT:
                    suffix = "" if n == 1 else f" {C.DIM}(×{n}){C.RESET}"
                    print(f"  {line}{suffix}")
                elif n == DEDUPE_LIMIT + 1:
                    print(f"  {C.DIM}… suppressing further repeats of this log{C.RESET}")

        script.on("message", on_message)

        try:
            script.load()
        except frida.InvalidArgumentError as e:
            print(f"  {C.RED}✗ load failed: {e}{C.RESET}")
            return False

        device.resume(pid)
        print(f"  {C.DIM}hooks live. interact with the app on the device now.{C.RESET}\n")

        # 3. hold for `hold` seconds, but exit early on Ctrl-C
        try:
            for _ in range(hold):
                time.sleep(1)
        except KeyboardInterrupt:
            print(f"\n{C.YELLOW}⨯ interrupted by user{C.RESET}")

    finally:
        try:
            if script is not None: script.unload()
        except Exception: pass
        try:
            if session is not None: session.detach()
        except Exception: pass
        try:
            if pid is not None: device.kill(pid)
        except Exception: pass

    # Summary of any deduped messages
    for desc, count in seen_errors.items():
        if count > 1:
            print(f"  {C.DIM}↳ '{desc[:80]}' fired {count}× total{C.RESET}")
    for key, count in seen_sends.items():
        if count > DEDUPE_LIMIT:
            print(f"  {C.DIM}↳ {key[:80]} fired {count}× total{C.RESET}")
    for line, count in seen_logs.items():
        if count > DEDUPE_LIMIT:
            print(f"  {C.DIM}↳ '{line[:80]}' fired {count}× total{C.RESET}")

    status = "with script error" if script_errored[0] else "ok"
    print(f"{C.GREEN}✓ done{C.RESET}  ({slug})  [{status}]\n")
    return not script_errored[0]


# ---------- interactive UI ----------
def interactive(scripts, target, hold):
    banner()
    print(f"Target: {C.BOLD}{target}{C.RESET}    Hold per script: {C.BOLD}{hold}s{C.RESET}")
    print(f"\n{C.BOLD}Categories:{C.RESET}")
    for k, v in CATEGORIES.items():
        count = len(filter_by_cat(scripts, k))
        print(f"  {C.CYAN}{k:<12}{C.RESET} {v}  {C.DIM}({count}){C.RESET}")

    print(f"\n{C.BOLD}Commands at the prompt:{C.RESET}")
    print(f"  {C.CYAN}l <cat>{C.RESET}        list scripts in category (default: jb_bypass)")
    print(f"  {C.CYAN}r <num>{C.RESET}        run script #N from the last listing")
    print(f"  {C.CYAN}a{C.RESET}              run ALL scripts from the last listing, one by one")
    print(f"  {C.CYAN}t <bundle>{C.RESET}     change target app")
    print(f"  {C.CYAN}h <secs>{C.RESET}       change per-script hold time")
    print(f"  {C.CYAN}q{C.RESET}              quit")
    print()

    current_list = filter_by_cat(scripts, "jb_bypass")
    list_scripts(current_list)

    while True:
        try:
            raw = input(f"{C.BOLD}fuzzer>{C.RESET} ").strip()
        except (EOFError, KeyboardInterrupt):
            print(); break
        if not raw: continue
        parts = raw.split(None, 1)
        cmd = parts[0].lower()

        if cmd == "q":
            break
        elif cmd == "l":
            cat = parts[1].strip() if len(parts) > 1 else "jb_bypass"
            if cat not in CATEGORIES and cat != "all":
                print(f"{C.RED}unknown category. valid: {', '.join(CATEGORIES)}, all{C.RESET}")
                continue
            current_list = scripts if cat == "all" else filter_by_cat(scripts, cat)
            list_scripts(current_list, None if cat == "all" else cat)
        elif cmd == "r":
            if len(parts) < 2:
                print(f"{C.RED}usage: r <num>{C.RESET}"); continue
            try:
                idx = int(parts[1])
                if idx < 1 or idx > len(current_list): raise ValueError
            except ValueError:
                print(f"{C.RED}bad index{C.RESET}"); continue
            run_script(current_list[idx - 1]["slug"], target, hold)
        elif cmd == "a":
            if not current_list:
                print(f"{C.RED}nothing to fire — list a category first{C.RESET}"); continue
            print(f"\n{C.MAGENTA}firing {len(current_list)} scripts. Ctrl-C to abort.{C.RESET}\n")
            for i, s in enumerate(current_list, 1):
                print(f"{C.BOLD}--- {i}/{len(current_list)} ---{C.RESET}")
                ok = run_script(s["slug"], target, hold)
                if not ok:
                    continue  # script errored — skip prompt, move on
                try:
                    ans = input(f"{C.YELLOW}did this one work? (y/n/q to abort loop) {C.RESET}").strip().lower()
                except (EOFError, KeyboardInterrupt):
                    break
                if ans == "q": break
                if ans == "y":
                    with open(WORKING_LOG, "a") as f:
                        f.write(f"{time.strftime('%Y-%m-%d %H:%M')}  {target}  {s['slug']}\n")
                    print(f"{C.GREEN}✓ logged: {s['slug']} → {WORKING_LOG}{C.RESET}")
            print(f"{C.GREEN}fire-all done{C.RESET}")
        elif cmd == "t":
            if len(parts) < 2: print(f"{C.RED}usage: t <bundle id>{C.RESET}"); continue
            target = parts[1].strip()
            print(f"{C.GREEN}target = {target}{C.RESET}")
        elif cmd == "h":
            if len(parts) < 2: print(f"{C.RED}usage: h <seconds>{C.RESET}"); continue
            try: hold = int(parts[1])
            except ValueError: print(f"{C.RED}bad number{C.RESET}"); continue
            print(f"{C.GREEN}hold = {hold}s{C.RESET}")
        else:
            print(f"{C.RED}unknown. commands: l, r, a, t, h, q{C.RESET}")


# ---------- entrypoint ----------
def main():
    p = argparse.ArgumentParser(description="Frida Codeshare Fuzzer")
    p.add_argument("--target", default=DEFAULT_TARGET, help="bundle id of the app to attack")
    p.add_argument("--hold", type=int, default=DEFAULT_HOLD_SECONDS, help="seconds to hold each script before killing")
    p.add_argument("--list", action="store_true", help="list scripts and exit")
    p.add_argument("--cat", choices=list(CATEGORIES) + ["all"], default="jb_bypass", help="category filter (with --list or --fire-all)")
    p.add_argument("--run", metavar="SLUG", help="run a specific @author/project slug and exit")
    p.add_argument("--fire-all", action="store_true", help="run every script in --cat sequentially and exit")
    p.add_argument("--no-prompt", action="store_true", help="in --fire-all, do NOT pause for y/n between scripts")
    args = p.parse_args()

    if shutil.which("frida") is None:
        sys.exit(f"{C.RED}frida CLI not found on PATH. activate your venv.{C.RESET}")

    scripts = load_index()

    if args.list:
        list_scripts(scripts, None if args.cat == "all" else args.cat); return
    if args.run:
        run_script(args.run, args.target, args.hold); return
    if args.fire_all:
        pool = scripts if args.cat == "all" else filter_by_cat(scripts, args.cat)
        print(f"firing {len(pool)} scripts against {args.target} (no-prompt={args.no_prompt})\n")
        loaded_ok = []   # scripts that loaded cleanly — log for later inspection
        for i, s in enumerate(pool, 1):
            print(f"{C.BOLD}--- {i}/{len(pool)} ---{C.RESET}")
            ok = run_script(s["slug"], args.target, args.hold)
            if ok: loaded_ok.append(s["slug"])
            if not ok: continue
            if args.no_prompt: continue
            try:
                ans = input(f"{C.YELLOW}did this one work? (y/n/q to abort) {C.RESET}").strip().lower()
            except (EOFError, KeyboardInterrupt):
                break
            if ans == "q": break
            if ans == "y":
                with open(WORKING_LOG, "a") as f:
                    f.write(f"{time.strftime('%Y-%m-%d %H:%M')}  {args.target}  {s['slug']}\n")
                print(f"{C.GREEN}✓ logged to {WORKING_LOG}{C.RESET}")
        # End-of-run summary if we suppressed prompts
        if args.no_prompt and loaded_ok:
            print(f"\n{C.BOLD}scripts that loaded cleanly (re-run any with --run):{C.RESET}")
            for slug in loaded_ok: print(f"  {C.CYAN}{slug}{C.RESET}")
        return

    interactive(scripts, args.target, args.hold)


if __name__ == "__main__":
    main()
