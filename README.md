# DPT Shell Unpacker — Unpacker by Fahad

**DPT Shell unpacker + static APK restore, rebuild & sign.**

Unpacker by Fahad detects the protection stack of an Android APK, extracts
any embedded real APK (repack tricks), and unpacks the payload with the right
backend — **DPT Shell**, LSParanoid, 360 Jiagu / ArkShell, B2Al proxy packer or
PairipProtect — then rebuilds the APK and signs it when build-tools are
available. Designed for Termux on Android and works on desktop
(Windows/Linux/macOS).

For a deep technical write-up of the **DPT Shell unpacker** (payload layout,
`assets/OoooooOooo` code store, key derivation, RC4 body decryption, hook
stripping, manifest rewrite, rebuild rules), see **[DPT-SHELL.md](DPT-SHELL.md)**.

Maintained by [Fahad (0xgf-18)](https://github.com/0xgf-18).

---

## Table of contents

- [Key features](#key-features)
- [Supported protections](#supported-protections)
- [How detection works](#how-detection-works)
- [One-shot auto mode](#one-shot-auto-mode)
- [Requirements](#requirements)
- [Install on Termux](#install-on-termux)
- [Build & run from source](#build--run-from-source)
- [Android app](#android-app)
- [Command line reference](#command-line-reference)
- [Mode deep dives](#mode-deep-dives)
  - [DPT Shell pipeline](#dpt-shell-pipeline)
  - [LSParanoid pipeline](#lsparanoid-pipeline)
  - [360 Jiagu / ArkShell pipeline](#360-jiagu--arkshell-pipeline)
  - [B2Al proxy packer pipeline](#b2al-proxy-packer-pipeline)
  - [PairipProtect pipeline](#pairipprotect-pipeline)
- [Outputs, signing & keystore](#outputs-signing--keystore)
- [Environment variables](#environment-variables)
- [Project layout](#project-layout)
- [Examples](#examples)
- [FAQ & troubleshooting](#faq--troubleshooting)
- [Limitations](#limitations)
- [Disclaimer](#disclaimer)

---

## Key features

- **DPT Shell unpacker** — `--mode dpt` statically restores DPT-Shell packed
  APKs: extracts the hidden payload dexes, recovers the key from
  `assets/d_shell_data_001` + the loader `.so`, decrypts method bodies,
  neutralises `JniBridge` / reflection hooks, rewrites the manifest and
  rebuilds a signed APK — no device required. Details: [DPT-SHELL.md](DPT-SHELL.md).
- **One-shot operation** — `bash run.sh app.apk` does everything: profile →
  extract embedded `origin.apk` (SignatureKiller / fake-360 re-packs) → recurse
  into the real app → auto-pick the correct unpacker → rebuild. No prompts.
- **Static first, runtime only when needed** — DPT, LSParanoid, B2Al, Pairip
  deprotection and embedded-repack extraction run entirely on the host. Ark
  needs a live device (adb, or Termux with `su` / Shizuku `rish`) unless you
  already have a dump (`--dump-dir`).
- **Broad static profiler** — fingerprints packers, protectors, obfuscators and
  runtimes across four scopes (dex strings, native libs, assets, manifest) with
  anchor gating and additive scoring.
- **Decoy handling** — detects fake-360 placeholder shells (`libjiagu_*.a`
  markers, Art-Jiagu NeoArk) and never abuses them; real re-packs are unwrapped
  automatically. The DPT rebuild additionally **strips decorative `libjiagu*`
  natives/assets** from the output when no real 360 wiring exists (no
  com.qihoo / com.stub / b2al manifest component and no jiagu reference in the
  payload dexes).
- **Rebuild + signing** — restores the real `Application` entry point, strips
  shell `appComponentFactory` / `JniBridge` glue, drops shell artifacts and
  decorative 360 decoys, zipaligns and signs with a generated keystore when
  build-tools / apksigner are available.
- **Termux-ready** — ships with `run.sh` that builds the CLI on first run via
  the Gradle wrapper (`gradlew`) and auto-locates `apktool.jar`
  (`./apktool.jar`, `$APKTOOL_HOME/apktool.jar` or `$HOME/apktool.jar`).
- **Mobile-friendly UI** — fixed-width ANSI cards sized for Termux screens.

---

## Supported protections

### Built-in pipelines (fully automated)

| Strategy | Protection | Type | Device needed |
| --- | --- | --- | --- |
| `dpt` | DPT Shell | static payload restore + key recovery (config AES + per-method RC4) | no |
| `lsparanoid` | LSParanoid | static string deobfuscation (smali rewrite) | no |
| `ark` | 360 Jiagu / ArkShell | runtime dump + rebuild | yes — adb, Termux `su` / Shizuku `rish`, or offline `--dump-dir` |
| `b2al` | B2Al proxy packer | static record-chain recover + rebuild | no |
| `pairip` | PairipProtect (VM) | delegated to `tools/RePairip.jar` | no |
| `embedded` | SignatureKiller / fake-360 re-packs | extract embedded `origin.apk`, recurse | no |

`embedded` is not a `--mode` value — it is handled automatically inside
`--mode auto-all` when the profiler detects a SignatureKiller-style embedded
APK.

### Detectable but external-tool routes

The profiler fingerprints these and prints the recommended vendor tool via
`--analyze` (they need a specialised backend, currently not wired in):

| Fingerprint | Tool |
| --- | --- |
| Bangcle / SecNeo 梆梆 | KeyDive |
| Tencent Legu 腾讯乐固 | KeyDive |
| Ijiami 爱加密 | KeyDive |
| Baidu Protect 百度加固 | KeyDive |
| APKProtect | KeyDive |
| DexProtector | KeyDive |
| AppKiller Protector | KeyDive |
| Unity IL2CPP | Auto-Il2cppDumper |
| Xamarin / .NET (Mono) | pyxamstore |
| React Native (Hermes bytecode) | hermes_rs |
| Flutter (Dart AOT) | blutter |
| Dex2C (native compile) | d2c |

---

## How detection works

`Profiler.analyze()` opens the zip once, then scans every fingerprint across
four independent scopes:

- **dex** — substring scan over every `classes*.dex` (Latin-1 view)
- **native** — basename match on `lib/**/*.so` entries
- **asset** — entry-name patterns over the zip listing
- **manifest** — substring match on the binary `AndroidManifest.xml`

Scoring is additive: every unique hit adds to `hits`, and likelihood is
`min(1.0, 0.42 + 0.16 * (hits-1))` — one weak hit lands near 0.42, several
cross-scope hits saturate at 1.0. **Anchor gating** prevents false positives: a layer is only reported when at
least one *discriminative* marker (e.g. `b2al`, `libjiagu`, `OoooooOooo`) is
physically present in a binary scope; generic strings like `com.qihoo` only add
confidence. A fingerprint may instead provide a **binary gate** (e.g. B2Al:
does a `classes*.dex` actually contain a decodable record chain?) which replaces
the text-anchor test; a passing B2Al gate also suppresses the overlapping
`ark360` text fingerprint.

**Decoy scan** — a separate pass looks for fake-360 placeholders (tiny
`libjiagu*` files under 2 KB, or files ≤ 4095 bytes containing `NeoArk`,
`Art-Jiagu` or `fake 360`) and SignatureKiller re-packs (a
`assets/SignatureKiller/…origin.apk` entry). When a *content proof* (placeholder
native / decoy marker) is found, the genuine ArkShell layer is suppressed.
Either way a `fake360` DECOY layer (likelihood 1.0, strategy `embedded`) is
emitted; it triggers only when at least one decoy hit exists.

`--analyze` additionally runs an optional **APKiD YARA** scan
(`tools/apkid`, contributed rules included) when Python + YARA are available.

---

## One-shot auto mode

`--mode auto-all` (the default when you run through `run.sh`):

1. **Profile** the APK.
2. **Embedded repack?** — when the profiler flags an embedded-app layer
   (SignatureKiller-style `assets/SignatureKiller/origin.apk`), extract it to
   `<out>/embedded/origin.apk` and **recurse** into it (depth limit 4). The
   hinted entry is tried first, then any `*origin.apk`, then any `assets/*.apk`.
3. **Raw?** — prints `APK IS RAW - nothing to unpack`, exits 0.
4. **Route** — pick the first built-in pipeline owned by the profiler
   (DPT / LSParanoid / Ark / B2Al, plus Pairip when `tools/RePairip.jar` is
   found).
5. **Decoy-only / classic fallback** — a decoy with no embedded APK and no real
   `lib/*jiagu*.so` shell is copied unchanged to `<out>/<name>-unpacked.apk`
   (`FAKE SHELL ONLY`). Otherwise the classic quick detectors (`DptDetector`,
   `LsparanoidDetector`, `ArkDetector`, `B2AlDetector`) are tried as a
   last-resort route; if nothing matches, the tool prints the protection stack
   and the recommended external tool.

Aliases: `auto-all`, `oneshot`, `full`, `single`, or menu choice `5`.

---

## Requirements

- JDK **17+** (Termux: `pkg install openjdk-17`)
- `apktool.jar` — needed only for the LSParanoid route, **not bundled**;
  `run.sh` auto-detects `./apktool.jar`, `$APKTOOL_HOME/apktool.jar` or
  `$HOME/apktool.jar` (or set `DPT_APKTOOL_JAR`)
- `tools/RePairip.jar` — bundled (~9 MB), required for PairipProtect
- Ark mode needs a device, or an existing dump:
  - `--device local` — on-device Termux. Default `--root auto` uses **Shizuku's
    `rish`** (no root) when it is installed, otherwise falls back to `su -c`.
  - `--device adb` — host with `adb` binary + USB/network device (`--root su`
    by default, or `--root bluestacks` for the Bluestacks whitelist PATH-hijack)
  - `--dump-dir <dir>` — offline mode, no device needed
  - `--dump frida` / `--dump auto` — deep in-memory scan with `frida-dexdump`;
    needs a running `frida-server` and a Python that has the `frida_dexdump`
    module (auto-detected, or pass `--frida-python` / set `DPT_PYTHON`)
- Gradle is optional — `run.sh` uses the included wrapper (`gradle-8.9`) if
  `gradle` is absent. The first build needs internet access to download Gradle
  and the Maven dependencies.

---
Youtube Video https://youtu.be/EQvlHzHL-t8?si=JLDmbGmbvRuJCA0A
## Install on Termux

```bash
pkg install openjdk-17 unzip git
termux-setup-storage            # allow /sdcard access
git clone https://github.com/0xgf-18/unpacker-by-fahad DPT-UNPACKER
cd DPT-UNPACKER
chmod +x gradlew run.sh
bash run.sh /sdcard/Download/app.apk
```

The repository has **no prebuilt binaries** (no APK, no jar, no `apktool.jar`).
The first `run.sh` call builds the CLI with `./gradlew --no-daemon installDist`
and then executes it; afterwards startup is instant. `run.sh` routes every
invocation through `--mode auto-all` unless you pass `--mode`, `--analyze`,
`--inspect` or `--help` yourself. Running `./run.sh` without an APK just prints
usage. Drop `apktool.jar` next to `run.sh` only if you need LSParanoid mode.

---

## Build & run from source

```bash
./gradlew --no-daemon installDist      # or: gradle --no-daemon installDist
java -Xmx1g -cp "build/install/fahad-unpacker/lib/*" com.dpt.unpack.MainKt app.apk
```

`installDist` produces `build/install/fahad-unpacker/` with launcher scripts
(`bin/fahad-unpacker`, `bin/fahad-unpacker.bat`) and `lib/*.jar`. There are no
prebuilt binaries and no `fatJar` task in the repository — `installDist` (or
`run.sh`) is the supported way to run the CLI. `./run.sh app.apk` performs the
same build automatically on first use and then launches the CLI.

Requires JDK 17+ (Gradle 8.9 wrapper); `build.gradle.kts` uses Kotlin 2.1.20
with JVM target 11. `settings.gradle.kts` includes `:engine` and `:android-app`.
The CLI lives in the root project (`src/main/kotlin/com/dpt/unpack/Main.kt`,
`rebuild/Signer.kt`) and depends on `:engine`; note that
`src/main/kotlin/com/dpt/unpack/` also contains older copies of engine files,
which are excluded from the root build.

---

## Android app

`android-app/` is a separate Android UI module (namespace
`com.dpt.unpack.app`, minSdk 26, compileSdk 35) for on-device DPT unpacking:

- **Installed Apps** tab (default) — searchable list of launchable user apps
  (system apps hidden), DPT-pack detection, "Analyze" + "Unpack" buttons; the
  result is saved to the public Downloads folder under `DPT-Unpacked/` via
  MediaStore and can be installed from there.
- **From Storage** tab — pick any `.apk` and run the same DPT check + unpack.
- The unpack flow itself is implemented by `UnpackOrchestrator.unpack()`
  (`DptDetector` → `OoooooOoooParser` → key recovery → `DexRestorer` →
  manifest/rebuild/sign using the bundled `assets/appkey.p12`).

Building it requires the Android SDK (`./gradlew :android-app:assembleDebug`).
No signed APK is checked into this repository (the `android-app/app/release/`
directory mentioned in older docs does not exist here).

---

## Command line reference

```
usage: dpt-unpacker <input.apk> [options]      (first positional = input)
```

| Option | Meaning |
| --- | --- |
| `-i, --input <apk>` | input APK |
| `-o, --output <dir>` | output directory (default `<name>-unpacked/` next to input) |
| `--mode <dpt\|lsparanoid\|ark\|b2al\|pairip\|auto\|auto-all>` | force a route |
| `--analyze` | profile only: protection stack + APKiD booster + recommendation |
| `--debug` | verbose output (stack traces on failure) |
| `--inspect` | DPT: **not implemented** — accepted and ignored; the normal DPT pipeline still runs (use `--analyze` for detection only) |
| `--crack` | accepted for compatibility; key cracking is always on (default) |
| `--dump-manifest` | DPT: **stub** — exits right after the banner |
| `--aes-key <hex>` | DPT: fallback body key, used only when automatic key recovery yields nothing (a recovered key takes precedence; ignored for plaintext code stores) |
| `--package <pkg>` | extra package-name candidate for DPT key recovery; overrides the manifest package for Ark |
| `--application <class>` | force the real Application class (dpt, ark, b2al) — use when auto-discovery picks a wrapper (e.g. `bin.mt.signature.KillerApplication`) instead of the app's real `Application` |
| `--build-key <key>` | DPT: extra build-key candidate (for v2.16+ build-key configs) |
| `--build-keys-file <f>` | DPT: load extra build keys from a file, one key per line |
| `-h, --help` | help |

### Ark / 360 options

| Option | Meaning |
| --- | --- |
| `--device <adb\|local>` | `adb` = host drives device (default); `local` = on-device Termux |
| `--root <auto\|su\|shizuku\|bluestacks>` | `auto` (default): local uses `rish` if installed, else `su`; `shizuku` forces `rish -c <cmd>` (adb-uid, **no root**, local only); `bluestacks` is adb-only |
| `--adb <path>` | path to adb binary (default PATH / `$ANDROID_HOME`) |
| `--timeout <sec>` | max seconds to wait for payload decrypt (default 120) |
| `--dump <disk\|frida\|auto>` | payload collection strategy (default `disk`): poll the device for `ark_payload_*.dex`; `frida` deep-scans the live process with `frida-dexdump`; `auto` falls back to Frida when disk polling fails |
| `--dump-dir <dir>` | offline: skip the device and read already-dumped `ark_payload_*.dex` or `classes*.dex` from dir |
| `--frida-host <host:port>` | frida-server endpoint (default `127.0.0.1:27042`) |
| `--frida-python <cmd>` | Python command that has the `frida_dexdump` module (default auto; also `DPT_PYTHON`) |
| `--application <class>` | force the real Application class |
| `--no-install` | do not (re)install the APK on the device |
| `--no-launch` | do not start the app (use with `--dump-dir` or an app that is already running) |

### Mode aliases

- DPT: `dpt`, `shell`, `1`
- LSParanoid: `lsp`, `lsparanoid`, `2`
- Ark: `ark`, `360`, `jiagu`, `3`
- Pairip: `pairip`, `repairip`, `4`
- B2Al: `b2al`, `b2`, `proxy`, `6`
- Auto-all: `auto-all`, `oneshot`, `full`, `single`, `5`

---

## Mode deep dives

### DPT Shell pipeline

Static, no device or root. `--mode dpt`. Full format notes:
**[DPT-SHELL.md](DPT-SHELL.md)**.

1. **Detect payload** — `DptDetector` requires a `classes.dex` with dex magic,
   at least one embedded payload dex and `assets/OoooooOooo`. Payload dexes are
   recovered from either the appended-ZIP layout (v1.12.2+: first `PK\x03\x04`
   inside the shell dex, entries streamed with `ZipInputStream`) or the legacy
   concatenated-DEX chain (skipping planted decoy PK headers).
   `OoooooOoooParser` parses `assets/OoooooOooo` (`u16 version`, `u16 dexCount`,
   `u32 offset[dexCount]`, then per-dex sections of `(methodIdx, size, blob)`
   records; also tolerates `size-first` ordering and an `0x6F`-XOR variant) into
   candidate layouts. The candidate whose record sizes best match each code
   item's `insns_size` capacity is used.
2. **Recover key** — `KeyRecovery.recover` reads the first `assets/**/*.so`,
   resolves the ELF symbol `DPT_UNKNOWN_DATA` (first 16 bytes = `soKey`),
   decrypts `assets/d_shell_data_001` with AES-CBC/PKCS#5 (IV = `soKey` with
   bytes 3 → `0x2f`, 9 → `0x76`) and validates the JSON config. Epoch A
   (v2.0–v2.15) uses the 16-byte `soKey` directly (AES-128); Epoch B (v2.16+,
   build-key) uses `HMAC-SHA256(soKey, "<pkg>_<buildKey>")` (AES-256) over
   package candidates from the
   manifest plus built-in release keys and `--build-key` / `--build-keys-file`.
   A store is treated as plaintext when the config asset is absent or the raw
   prologue score is ≥ 0.6. `--aes-key` is only a fallback when recovery returns
   nothing; `--debug` prints candidates.
3. **Restore dex bodies** — `DexRestorer` copies each record to its code item
   at `codeOff + 16` (RC4 with key `aesKey || LE32(methodIdx)` when encrypted,
   raw otherwise; tails zero-filled; mismatches counted), then
   `DptHookStripper` neutralises runtime hooks: 150-byte (75 code-unit) static
   synthetic helper bodies invoked with `{}` from the same class become
   `return-void` + NOPs, and 35c invokes of `JniBridge` methods are zeroed in
   place (unless the dex defines its own bridge). `DexChecksum.fix` rewrites
   SHA-1 + Adler-32.
4. **Rebuild** — `ArkDexTools.discoverRealApplication` picks the real
   `Application` (walks protection bases like `bin.mt.signature.KillerApplication`
   down to the concrete leaf subclass); `AxmlManifest.setApplicationName`
   points `<application android:name>` at it via an in-place binary AXML
   rewrite and `appComponentFactory` is removed (prevents
   `ClassNotFoundException > ProxyComponentFactory`). If no Application is found
   both attributes are stripped. `Fake360Detector` strips decorative `libjiagu*`
   / NeoArk entries when the manifest and payload dexes contain no 360 wiring.
   `ApkRebuilder` drops the DPT artifacts (`assets/OoooooOooo`,
   `d_shell_data_001`, `assets/vwwwwwvwww*`, other shell assets, `META-INF/*`,
   the old shell dexes), copies everything else and adds the restored dexes.
   `signAndDeliver` then runs zipalign + apksigner with a generated throwaway
   keystore (or leaves the APK unsigned with a note; see
   [Outputs, signing & keystore](#outputs-signing--keystore)).
5. **Finalize** — prints the SHA-256 result card and `tidyOutdir` deletes the
   intermediates, leaving only `<name>-unpacked.apk`.

Two top-level flags are dead ends: `--inspect` is ignored (full pipeline runs)
and `--dump-manifest` exits after the banner.

### LSParanoid pipeline

Static, six stages, requires `apktool.jar`:

1. **Detect** — `LsparanoidDetector` (`org.lsposed.lsparanoid`,
   `DeobfuscatorHelper` markers).
2. **Locate apktool** — `ExternalTool.findApktool`: `DPT_APKTOOL_JAR`,
   `apktool.jar` next to the running tool, `./apktool.jar`,
   `$APKTOOL_HOME/apktool.jar`, the Android app's files dir, then an `apktool`
   command on `PATH`. `apktool.jar` is not shipped in the repo.
3. **Decode** — `apktool d -f -o <out>` (if the APK being unpacked already
   lives inside `<out>`, e.g. a recursed embedded APK, a `.work` subdirectory is
   used instead so the input is not deleted).
4. **Deobfuscate** — `SmaliDeobfuscator` resolves every `getString()` call
   against the embedded encrypted string tables; reports rounds, resolved /
   total / skipped / errors and recovered string arrays; `cleanup = true`
   strips the LSParanoid runtime glue.
5. **Rebuild** — `apktool b` → `<out>/../<name>-rebuilt.apk`.
6. **Sign** — `signAndDeliver` moves/signs it to `<out>/<name>-unpacked.apk`;
   the decoded smali tree and the intermediate `-rebuilt.apk` are removed on
   success.

### 360 Jiagu / ArkShell pipeline

Runtime dump, requires a device (adb, or Termux with `su`/Shizuku `rish`) or an
existing dump (`--dump-dir`):

1. **Detect** — `ArkDetector` looks for the `b2al` class prefix, `StubApp`,
   native `libjiagu*` artifacts and the shell proxy `<application>`
   (e.g. `b2al.encryp.vip`).
2. **Collect payloads** —
   - *device:* installs the APK (`adb install -r -t`; `pm install -r -t` via
     `su` or `rish` — `rish` installs from a temp file, `su` pipes to stdin),
     launches it (`am start -n <pkg>/<activity>`, or `monkey -p <pkg> 1` when no
     launcher activity is known), then polls for `ark_payload_*.dex` under
     `/data/data/<pkg>/code_cache/*/` and `/data/data/<pkg>/code_cache/` until
     `--timeout` expires (wider fallback: `classes*.dex` in the same places).
     Files are sorted by the numeric suffix and read over the privileged shell.
   - *Frida (`--dump frida` / `--dump auto`):* `FridaDumper.dumpInMemory` runs a
     deep in-memory scan via `frida-dexdump`; `auto` falls back to it when disk
     polling fails.
   - *offline:* `--dump-dir` reads `ark_payload*.dex` / `classes*.dex` from the
     directory, sorted by index — no device contact at all.
3. **Extract + fix** — `ArkOatExtractor` accepts plain dex dumps or scans ELF/OAT
   containers (magic `dex\n035..040`, header size `0x70`, endian tag
   `0x12345678`) and slices out the embedded dex; `DexChecksum.fix` repairs the
   checksum/signature; `DexValidator.validate` results are printed only with
   `--debug`. The dexes are written as `patched_dex/classes*.dex`.
4. **Application entry** — `ArkDexTools.discoverRealApplication(stubDex,
   payloadDexes, --application)` finds the real `Application` subclass (leaf of
   the inheritance chain, matched against names referenced in the stub dex);
   `AxmlManifest.setApplicationName` rewrites the manifest, or the stub marker
   is stripped when no custom Application exists.
5. **Rebuild + sign** — `ArkRebuilder` drops the old `classes*.dex`, signature
   files (`META-INF/*.MF/.SF/.RSA/.DSA/.EC`, `*CERT*`, `MANIFEST.MF`), and
   packer stub libs (`*B2alStub*`, `*ArkStub*`, `*JiaguStub*`), installs the
   recovered dexes, keeps all other resources/libs, then signs to
   `<out>/<name>-unpacked.apk` and tidies the output dir.

### B2Al proxy packer pipeline

Fully static, no device. The shipped `classes.dex` is a small proxy stub whose
body is a chain of XOR-encrypted DEX records plus a trailer (never assumes a
fixed build offset — the chain end is auto-detected):

1. **Detect + recover** — `B2AlDetector` reads the record count from the last 4
   bytes, probes candidate block-ends before EOF (decrypt the first `0x2C` bytes,
   check dex magic + header `file_size` + endian tag), walks the whole chain
   backwards and validates every record (`plain[i] ^ key[i & 63]`).
2. **Trailer / Application** — the real Application class name can be recovered
   from the trailer (`n - 0x48`, 32 bytes XOR `key0`); `--application` takes
   precedence, and otherwise `ArkDexTools.discoverRealApplication` searches the
   recovered dexes. If none is found the pipeline aborts and asks for
   `--application`.
3. **Restore** — the records are written back as a dedicated multidex
   (`classes.dex … classesN.dex`).
4. **Manifest** — `<application android:name>` is repointed at the real
   Application via the in-place AXML string-pool patch (UTF-8 and UTF-16 pools).
5. **Rebuild + sign** — `ArkRebuilder` drops the proxy carrier, old signature
   files and packer stub libs (`*B2alStub*`, `*ArkStub*`, `*JiaguStub*`),
   installs the recovered dexes, then zipalign + apksigner (or unsigned
   fallback).

### PairipProtect pipeline

Delegates to the vendored `tools/RePairip.jar` (discovery order:
`$DPT_REPAIRIP_JAR`, next to the running tool, `tools/RePairip.jar` walking up
from classpath entries, cwd, then bare `RePairip.jar`):

1. **Load/merge** — `java -jar RePairip.jar -i <input.apk|input.apks>` (log/
   merge instrumentation for `.apks` bundles).
2. **Translation patch** — if a captured `pairip.json` is found
   (`<out>/pairip.json` or `<name>-pairip.json` next to the APK, e.g.
   `app-pairip.json` for `app.apk`) the static translation patch is applied
   (`-t pairip.json`).
3. **Output** — produced by RePairip; the tool prints that the output is written
   next to the input. `-o` is only used for the `pairip.json` lookup.

---

## Outputs, signing & keystore

- **DPT / LSParanoid / Ark / B2Al** → `<out>/<name>-unpacked.apk`. `<out>`
  defaults to `<name>-unpacked/` beside the input; `-o` overrides it.
- **Auto-all on an embedded repack** → the inner APK is unpacked inside
  `<out>/embedded/` (result: `<out>/embedded/<inner-name>-unpacked.apk`, e.g.
  `origin-unpacked.apk`); the outer wrapper produces no top-level APK.
- **Fake-360 decoy with no embedded APK and no real `lib/*jiagu*.so`** — the
  input is delivered unchanged as `<out>/<name>-unpacked.apk`
  (`FAKE SHELL ONLY`), with no rebuild or signing.
- **Pairip** → output is produced by RePairip next to the input file.
- **Intermediates are not kept on success.** `tidyOutdir` removes everything
  except the final APK (unsigned/aligned APKs, `patched_dex/`, the decoded smali
  tree, `dpt-dumper.jks`, `.idsig` sidecars, the staged `<name>-rebuilt.apk`).
  Only a failed run leaves its intermediates behind for inspection.
- **Signing** — `DPT_BUILD_TOOLS` (must contain `lib/apksigner.jar`) or the
  newest `build-tools/*` under `ANDROID_HOME` is used first; otherwise
  `apksigner`/`zipalign` on `PATH`. `Signer.ensureKeystore` generates a throwaway
  `dpt-dumper.jks` in the output dir (RSA 2048, alias `dpt-dumper`, store/key
  password `dptunpack`). If no signer works the rebuilt APK is delivered
  **unsigned** with a note; a missing `zipalign` only skips alignment.

---

## Environment variables

| Variable | Purpose |
| --- | --- |
| `DPT_APKTOOL_JAR` | path to `apktool.jar` (LSParanoid) |
| `APKTOOL_HOME` | directory holding `apktool.jar` (checked after `./apktool.jar`, before `PATH`) |
| `DPT_REPAIRIP_JAR` | path to `RePairip.jar` (pairip mode) |
| `DPT_BUILD_TOOLS` | Android build-tools dir used for signing (must contain `lib/apksigner.jar`) |
| `ANDROID_HOME` | fallback for build-tools (signing) and `platform-tools/adb` |
| `DPT_APKID_CMD` | command for the optional APKiD scan in `--analyze` (e.g. `apkid` or `python -m apkid`); otherwise `apkid` on `PATH` or the vendored `tools/apkid` checkout via Python |
| `DPT_PYTHON` | Python command with the `frida_dexdump` module for `--dump frida/auto` (same as `--frida-python`) |
| `NO_UTF8` | set to disable the UTF-8 line-drawing glyphs in CLI output |

`run.sh` auto-sets `DPT_APKTOOL_JAR` from `./apktool.jar` (or
`${APKTOOL_HOME:-$HOME}/apktool.jar`) when unset.

Engine-only modules (`finalization/`, `dynamic/`, `privilege/`, `processing/`,
`ark/AndroidSuDevice.kt`, `ark/FridaDumper.kt` strategies, …) also read
`DPT_STORE_PASS`, `DPT_KEY_PASS`, `DPT_KEY_ALIAS`, `DPT_SU_PATH`, `DPT_STRATEGY`
and `DPT_MONITOR_WAIT_MS`; those are not used by the CLI pipelines or the
current Android DPT flow.

---

## Project layout

```
unpacker-by-fahad/
├── run.sh                    # Termux launcher: builds + one-shot auto mode
├── gradlew, gradlew.bat, gradle/wrapper/    # Gradle 8.9 wrapper
├── build.gradle.kts, settings.gradle.kts    # root CLI + :engine + :android-app
├── DPT-SHELL.md              # DPT Shell format & unpacking reference
├── src/main/kotlin/com/dpt/unpack/
│   ├── Main.kt               # CLI, auto-all orchestration, UI
│   └── rebuild/Signer.kt     # zipalign + apksigner wrapper
│                             # (other files here are legacy copies; the build
│                             #  uses the :engine module instead)
├── engine/src/main/kotlin/com/dpt/unpack/
│   ├── detection/            # Profiler, DptDetector, Fake360Detector, ApkIdRunner, …
│   ├── code/                 # OoooooOooo layout parser
│   ├── crack/                # DPT key recovery (recover + recoverByAnalysis)
│   ├── crypto/               # DPT/LSP crypto primitives
│   ├── dex/                  # dex parsers, DummyJniBridge
│   ├── restore/              # DexRestorer, DptHookStripper
│   ├── lsp/                  # LsparanoidDetector, SmaliDeobfuscator, ExternalTool
│   ├── ark/                  # ArkDetector, ArkDumper (adb/local/bluestacks),
│   │                         # ArkOatExtractor, ArkDexTools, ArkRebuilder, FridaDumper
│   ├── b2al/                 # B2AlDetector (proxy carrier record-chain recover)
│   ├── axml/                 # binary AndroidManifest read + patch
│   ├── rebuild/              # ApkRebuilder, validators, rebuild workspace helpers
│   ├── tools/                # RePairipTool
│   ├── checksum/ validate/ elf/ extraction/ util/
│   └── capability/ dynamic/ finalization/ privilege/ processing/
│                             # engine-only modules, not wired into CLI pipelines
│                             # (capability.ExtractionValidator is used by the app)
├── engine/src/test/kotlin/…  # JUnit 5 tests (portable tests + sample-gated tests)
├── android-app/              # Android UI module (MainActivity, UnpackOrchestrator,
│                             # AppListAdapter; assets/appkey.p12)
├── tools/
│   ├── RePairip.jar          # PairipProtect deprotector (vendored, ~9 MB)
│   ├── apkid/                # vendored APKiD checkout (--analyze booster)
│   ├── unpack_any_apk.py     # standalone helper script
│   └── INTEGRATIONS.md
└── research/                 # background research notes / catalogues
```

---

## Examples

```bash
# fully automatic (Termux)
bash run.sh com.example.app.apk

# analyse only: stack + recommendation
bash run.sh app.apk --analyze

# force a specific route
bash run.sh app.apk --mode dpt
bash run.sh app.apk --mode lsparanoid
bash run.sh app.apk --mode pairip

# B2Al proxy packer: static record-chain recover + rebuild
bash run.sh app.apk --mode b2al

# fake-360: SignatureKiller repack (assets/SignatureKiller/origin.apk) is unwrapped + recursed
bash run.sh app.apk
# ... a decoy shell with no embedded APK and no real lib/*jiagu*.so is reported
# as FAKE SHELL ONLY and the input is copied unchanged to <name>-unpacked.apk.

# ark on a rooted phone via Termux su
bash run.sh app.apk --mode ark --device local

# ark driven by a host pc
bash run.sh app.apk --mode ark --device adb --adb /path/to/adb

# ark fully offline from a previous dump
bash run.sh app.apk --mode ark --dump-dir ./dumped --no-install --no-launch

# output to a custom directory
bash run.sh app.apk -o ./out
```

### Fully static unpacking (no device, no root)

Most routes run entirely on the machine/phone without touching a device:

| Protection | Static? | Notes |
| --- | --- | --- |
| DPT (dex-shell) | ✅ | payload restore + key recovery, offline |
| LSParanoid | ✅ | smali-level deobfuscation via local apktool |
| B2Al proxy packer | ✅ | static record-chain recover + multidex rebuild |
| Fake-360 decoy / marker-only shell | ✅ | embedded `origin.apk` is extracted, or the input is copied unchanged (`FAKE SHELL ONLY`) |
| SignatureKiller re-pack | ✅ | embedded `origin.apk` extracted + recursed |
| PairipProtect translation | ✅ | offline with the bundled `tools/RePairip.jar` (+ captured `pairip.json` for the translation patch) |
| Real 360 / ArkShell (offline) | ❌ | payload only exists at runtime; use a device (adb / `su` / Shizuku) or a captured dump (`--dump-dir`) |

Run everything with one command:

```bash
bash run.sh app.apk           # auto-all: profile -> extract -> pick the best static route
bash run.sh app.apk --analyze # explain what it will do
```

### Unpack 360 / Ark on a non-rooted phone (Shizuku)

Shizuku runs the server as the **adb (shell)** user, which is enough for Ark
dumping — the decrypted `ark_payload_*.dex` payloads land in
`/data/data/<pkg>/code_cache/` after the app starts and are readable by that uid.
No root required.

1. Install **Shizuku** and start it (`adb` mode via USB/wireless, or root).
2. **Shizuku app → "Use Shizuku in terminal apps" → Export files** — this
   exports the `rish` script + `rish_shizuku.dex` to a folder.
3. In **Termux**: `termux-setup-storage`, then move the two files from the
   export folder into Termux's private directory (Android 14+ refuses writable
   dex, so `~/` or `$PREFIX/bin` works, not `/sdcard`) and fix permissions:

   ```bash
   mv ~/storage/shared/rish/rish* $PREFIX/bin/
   chmod +x $PREFIX/bin/rish
   chmod 400 $PREFIX/bin/rish_shizuku.dex   # required on Android 14+
   export RISH_APPLICATION_ID=com.termux
   rish -c 'id'                             # sanity check: runs as shell/uid
   ```

   No Shizuku-side grant is needed for Termux — `rish` runs the command as the
   server itself.
4. Run the unpacker:

   ```bash
   bash run.sh app.apk --mode ark --device local --root shizuku
   ```

   Or simply `--root auto` (default) — it picks `rish` automatically if it is
   installed, else falls back to `su`.

Notes:

- Shizuku must be **running** when the dump happens (restart it after a reboot).
- If the payload read is denied for a specific app, that app's files are not
  world-readable for that user; root is the only fallback there.
- `installApk` goes through `pm install`, which the adb user may use; if it
  fails, install the APK manually and run with `--no-install`.

---

## FAQ & troubleshooting

**It asks a menu instead of running automatically** — the interactive menu only
appears when the CLI runs with a console attached and no `--mode` was given
(e.g. `java -cp … com.dpt.unpack.MainKt app.apk`). `run.sh` adds `--mode auto-all`
unless you pass a mode yourself, so it never prompts.

**`apktool not found (set DPT_APKTOOL_JAR...)`** — LSParanoid mode needs
`apktool.jar`, which is **not bundled**. Download it, drop it next to `run.sh`
(or in `$APKTOOL_HOME`), or `export DPT_APKTOOL_JAR=/path/to/apktool.jar`.

**Ark says `adb not found - install platform-tools`** — no adb host set up.
Use `--device local` on Termux (with `su` or Shizuku `rish`), pass
`--adb <path>`, or set `ANDROID_HOME`. `--dump-dir` works without any device.

**Output is unsigned** — no `apksigner` found in `DPT_BUILD_TOOLS`,
`ANDROID_HOME/build-tools/*` or `PATH`. Install Android build-tools, or set
`DPT_BUILD_TOOLS`, or sign the APK yourself.

**`--inspect` did nothing / `--dump-manifest` printed only the banner** — both
are currently unimplemented in the CLI (see [Command line reference](#command-line-reference)).
Use `--analyze` to inspect an APK without unpacking it.

**`no packer/protector fingerprint found`** — the APK looks raw; verify with
`--analyze`.

**`protection stack: ... no built-in pipeline for 'x'`** — detected a backend
that ships as an external tool (KeyDive / blutter / ...). See the
[Supported protections](#supported-protections) table for the recommended tool.

---

## Limitations

- Ark/360 dex decryption happens **at runtime** on the real device — you need
  adb access, Termux with `su` or Shizuku `rish`, or an already-captured dump
  (`--dump-dir`). Root is not strictly required when Shizuku can read the app's
  `code_cache`.
- `--inspect` and `--dump-manifest` are accepted but not implemented (no-op /
  banner-only exit). `--aes-key` is a fallback, not a hard override.
- Frida collection (`--dump frida|auto`) always uses the default `frida-dexdump`
  deep scan; the extra strategies available in the engine's `FridaDumper` are
  not exposed on the CLI.
- B2Al records preceded by an `ARKS` marker are rejected as unsupported; the
  other record chains are recovered statically.
- Nested embedded chains are recursed up to a depth of 4, then refused to avoid
  infinite unpacking loops.
- Static routes (DPT / LSParanoid / B2Al / Pairip) can be defeated by newer
  packer versions; key-recovery heuristics cover the known layout families.
- No license keys / commercial signing; outputs rely on your own keystore or the
  generated throwaway one.

---

## License

Copyright © 2026 Fahad (0xgf-18). **All rights reserved.**

You may **use** this tool freely for personal, non-commercial purposes. All
other rights remain with the author: copying, modifying, redistributing or
commercial use requires the author's explicit written permission. See the
[LICENSE](LICENSE) file for full terms.

---

## Disclaimer

For **security research and educational purposes only**. Only unpack APKs you
own or are explicitly authorised to analyse. The author is not responsible for
misuse.
