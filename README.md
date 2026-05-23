# frida-codeshare-fuzzer

Browse, pick, and fire community Frida scripts from
[codeshare.frida.re](https://codeshare.frida.re) against an iOS app on a USB
device. Designed for pentesters who want to try many jailbreak / SSL / biometric
bypasses quickly without copy-pasting scripts or wrestling with the Frida REPL.

```
$ python3 fuzzer.py --target com.example.app --cat jb_bypass --hold 8 --fire-all --no-prompt
firing 24 scripts against com.example.app

--- 1/24 ---
▶ launching  @patarisac/iossecuritysuite-bypass
  ↳ shimmed (bridge + polyfill, via frida-compile)
  → Bypassing IOSSecuritySuite...
  → Hooked & Bypassed: $s16IOSSecuritySuiteAAC13amIJailbrokenSbyFZ
✓ done  [ok]
```

## What it does

- Curated catalog of **46 iOS scripts** across 4 categories — jailbreak
  bypass (24), SSL pinning (17), biometric (3), JB recon (2).
- Downloads each script from `codeshare.frida.re` on demand and caches it on
  disk.
- Auto-wraps Frida-16-era scripts with a compatibility shim so they run on
  Frida 17 (polyfills `Module.enumerateSymbolsSync`, restores the `ObjC`/`Java`
  globals via the bridge).
- Spawns the target app via the Python Frida binding (no interactive REPL),
  loads the script, holds for N seconds, then auto-kills.
- Deduplicates flooded `send()` / `console.log` / error output (first 3
  occurrences shown, rest counted).
- `--fire-all` cycles through every script in a category sequentially.

## Requirements

- Python 3.10+
- `frida` and `frida-tools` (Frida 17+) — `pip install frida-tools`
- `frida-compile` on `$PATH` (ships with `frida-tools`; needed when a script
  uses the `ObjC` bridge and has to be bundled)
- A jailbroken iOS device with `frida-server` running (same major version as
  your laptop's Frida)
- For the ObjC bridge bundling step: a directory containing
  `node_modules/frida-objc-bridge` (run `npm install frida-objc-bridge` once).
  The script's `BRIDGE_PROJECT_DIR` constant points to it; edit if your
  layout differs.

## Install

```sh
git clone https://github.com/<you>/frida-codeshare-fuzzer.git
cd frida-codeshare-fuzzer
pip install -r requirements.txt
npm install frida-objc-bridge      # one-time, for the ObjC compat path
```

## Usage

```sh
# List every jailbreak-bypass script in the catalog
python3 fuzzer.py --list --cat jb_bypass

# Run one specific script
python3 fuzzer.py --run @patarisac/iossecuritysuite-bypass \
                  --target com.example.app --hold 10

# Loop through every JB bypass; auto-skip broken scripts; no y/n prompts
python3 fuzzer.py --target com.example.app --cat jb_bypass \
                  --hold 8 --fire-all --no-prompt

# Try every SSL pinning bypass against another app
python3 fuzzer.py --target com.example.bank --cat ssl --fire-all --hold 30
```

Flags:

| Flag | Default | Meaning |
|---|---|---|
| `--target` | `com.15five.15Five` | Bundle id of the app to attack |
| `--cat` | `jb_bypass` | `jb_bypass`, `ssl`, `biometric`, `jb_recon`, `all` |
| `--hold` | `60` | Seconds the script stays loaded per run |
| `--list` | | Print catalog and exit |
| `--run @author/slug` | | Run one script and exit |
| `--fire-all` | | Loop through every script in `--cat` |
| `--no-prompt` | | In `--fire-all`, skip the y/n prompt between scripts |

Successful scripts (you answered `y`) are appended to
`/tmp/frida_codeshare_working.txt`.

## How it works

For each script:

1. **Fetch.** Download via `https://codeshare.frida.re/api/project/<author>/<name>/`.
   Cache at `~/.cache/frida_fuzzer/`.
2. **Shim.** If the script uses `ObjC.` or `Java.`, prepend the bridge import
   + polyfill and bundle via `frida-compile`. Otherwise just prepend the
   polyfill (`frida16_compat.js`) so static helpers like
   `Module.enumerateSymbolsSync` exist.
3. **Spawn.** `device.spawn([target])` via the Python Frida binding — no CLI,
   no REPL.
4. **Inject.** Load the (shimmed) JS, register a message handler that dedupes,
   resume the app.
5. **Hold.** Sleep `--hold` seconds while you observe the device.
6. **Kill.** `device.kill(pid)`. Tag the run `[ok]` or `[with script error]`.

## Catalog

`codeshare_index.json` is a hand-curated subset of
`codeshare.frida.re/search/?query=ios` + `?query=jailbreak`. Junk entries
(`test`, single-letter slugs, etc.) excluded.

To refresh: paste the search results into the JSON and re-categorise. There's
no auto-refresh — community scripts get added rarely enough that a manual
review is reasonable.

## Categories

| `cat` | Count | Scope |
|---|---|---|
| `jb_bypass` | 24 | Jailbreak detection bypass — IOSSecuritySuite, FreeRASP, JailMonkey, Trusteer, palera1n-specific, etc. |
| `ssl` | 17 | SSL pinning / proxy bypasses |
| `biometric` | 3 | Touch/Face ID |
| `jb_recon` | 2 | Wordlist catchers — observation, not bypass |

## Caveats

- **Many codeshare scripts predate Frida 17** and rely on globals
  (`ObjC.classes`) or static helpers that were removed. The shim handles
  most of these but not all. Errors show up as `[with script error]` — that's
  expected, not a bug in this tool.
- **No automated "did it work?" detection.** You look at the device. This is
  intentional — UI-fingerprint diffing was prototyped and removed; it added
  noise without reliable signal.
- **Some scripts hook syscalls aggressively** (`sysctl`, `fork`, `getppid`)
  and can destabilise iOS over repeated runs. If your device starts
  respringing during `--fire-all`, reboot and re-jailbreak; consider
  shorter `--hold` or skipping the noisiest entries.

## Legal

For use on apps you own or are authorised to test. Don't be a jerk.

## License

MIT — see `LICENSE`.
