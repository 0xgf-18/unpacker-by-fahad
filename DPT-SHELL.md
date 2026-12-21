# DPT Shell Unpacker — Format & Unpacking Reference

Technical notes for the **DPT Shell unpacker** built into *Unpacker by Fahad*
(`--mode dpt`). Everything here is derived from the code in this repository
(`engine/src/main/kotlin/com/dpt/unpack/…`), which is the implementation the
`dpt` pipeline actually runs.

> **TL;DR** — DPT Shell hides the real `classes*.dex` payloads inside the shell
> `classes.dex`, replaces every method body with a blob stored in
> `assets/OoooooOooo`, and encrypts its config in `assets/d_shell_data_001`.
> This unpacker extracts the payload dexes, recovers the key from the loader
> `.so`, decrypts the method bodies (RC4), neutralises the injected
> `JniBridge` / reflection hooks, rewrites `AndroidManifest.xml`, and rebuilds a
> standalone APK.

---

## 1. APK anatomy of a DPT-Shell packed app

| Entry | Role |
| --- | --- |
| `classes.dex` | Shell / proxy dex. Also carries the payload dex images. |
| `assets/OoooooOooo` | Code store: per-method encrypted (or plaintext) `insns` blobs, grouped per payload dex. |
| `assets/d_shell_data_001` | Shell config (JSON), AES-CBC encrypted. Present in current builds. |
| `assets/*.so` | Native loader (the first `assets/**/*.so` is read by the key recovery). Holds the `DPT_UNKNOWN_DATA` key symbol. |
| `assets/vwwwwwvwww…` | Shell loader assets (dropped on rebuild). |
| `assets/OOooooOooo*`, `assets/OooooOOooo` | Additional DPT shell artifacts (dropped on rebuild). |
| `META-INF/*` | Original signature files (dropped on rebuild). |
| `lib/…`, `res/…`, `resources.arsc` | The app's own resources and libraries — copied to the rebuilt APK. |

The payload dexes themselves are normal DEX files (magic `dex\n035\0`,
`file_size` intact); only the `insns` array of the code items it owns has been
replaced by the packed blob (or encrypted in place).

### 1.1 How payload dexes are stored in the shell dex (`DptDetector`)

Two layouts are recognised:

1. **Appended ZIP (v1.12.2+ "combineDexZipWithShellDex" scheme, preferred)** —
   the first `PK\x03\x04` inside `classes.dex` starts a ZIP stream whose local
   entries are the payload dexes (`classes.dex`, `classes2.dex`, …). A trailing
   4-byte little-endian length is byte-swapped (BSWAP) by the native side; the
   reader does not need it because `ZipInputStream` stops at the real end of the
   entries. Falsified/decoy central-directory records are ignored.
2. **Concatenated DEX chain (legacy)** — payload dex images sit back-to-back
   inside the shell dex. Each candidate is located by the `dex\n035\0` magic
   plus a plausible header `file_size` (≥ 112, inside the shell dex). A planted
   decoy (`PK\x03\x04` local-file header with extra fields) can sit between two
   payload dexes; the scanner skips it using the local header's name/extra
   lengths. The longest valid chain wins.

`DptDetector.detect()` reports DPT only when **both** a non-empty payload dex
list (from a `classes.dex` that starts with the dex magic) **and**
`assets/OoooooOooo` are present.

---

## 2. Code store format — `assets/OoooooOooo`

Parsed by `OoooooOoooParser`:

```
u16  version
u16  dexCount                      // 1..64
u32  sectionOffset[dexCount]       // relative to asset start, may be unsorted

// for each section (sorted by offset; section end = next offset or EOF):
u16  methodCount
repeat methodCount times:
    u32  methodIdx                 // index into the payload dex method_ids
    u32  size                      // blob length in bytes
    u8   blob[size]
```

Variants the parser tolerates:

| Variant | Record header | Payload |
| --- | --- | --- |
| `standard` | `methodIdx`, `size` | raw blob |
| `size-first` | `size`, `methodIdx` | raw blob |
| `size-first+xor` | `size`, `methodIdx` | every byte XOR `0x6F` |

The XOR variant is auto-detected: the parser samples up to 4096 blob bytes and
switches to XOR mode when the `0x6F` byte frequency is ≥ 15 %.

Because a section can be parsed several ways, the parser returns up to 24
candidate combinations (`version`, `dexCount`, `sections: dexIndex → [CodeRecord]`).
The CLI scores each candidate against the payload dexes: a record whose length
equals the target code item's `insns_size` scores +1.0, longer scores −2.0,
shorter −0.25, unknown `methodIdx` −0.5; the highest total wins.

---

## 3. Keys & crypto (`DptCrypto`, `KeyRecovery`, `ElfParser`)

### 3.1 Loader symbol → `soKey`

`ElfParser.readSymbolData()` resolves the ELF symbol **`DPT_UNKNOWN_DATA`** in
the first `assets/**/*.so`. In the C source it is a 17-byte string array
(`uint8_t DPT_UNKNOWN_DATA[] = "…"`); DPT overwrites the first 16 bytes, so the
**first 16 bytes** are the `soKey`. The ELF parser handles both ELF32 and ELF64,
both endiannesses, and `.symtab`/`.dynsym`.

### 3.2 Config (`assets/d_shell_data_001`)

* Cipher: **AES-CBC / PKCS#5** (AES-128 with the 16-byte Epoch A key, AES-256
  with the 32-byte Epoch B key).
* IV: `generateIv(soKey)` = a copy of the 16-byte `soKey` with byte `3` set to
  `0x2f` and byte `9` set to `0x76`.
* A successful decryption is validated as JSON containing at least one of
  `app_name`, `jni_cls_name`, `dex_sign`, `risk_check_flags`.
* The config JSON may also carry an `"AesKey": "<64 hex>"` field (used by the
  analysis-based recovery in `KeyRecovery.recoverByAnalysis`).

Two key generations are tried:

| Epoch | Versions | Config key | Resulting body key (`aesKey`) |
| --- | --- | --- | --- |
| A | v2.0.0 – v2.15.0 | `soKey` (16 bytes) directly | `soKey` (16 bytes) |
| B | v2.16.0+ (build-key) | `HMAC-SHA256(soKey, "<package>_<buildKey>")` (32 bytes) | the derived 32-byte key |

`package` candidates are mined from package-like strings in the manifest string
pool (`AxmlStrings.extract`), plus `--package`. Build-key candidates are:

* built-in release keys — v2.21.0 `e8847a55e441d84`, v2.20.0 `778f83cf9a960a01`
  (also mapped from loader file name `…2a80863609dc72ed.so`);
* every value from `--build-key`;
* every non-empty line of the file passed to `--build-keys-file` (one key per
  line, trimmed).

### 3.3 Method-body cipher

Each code item is encrypted separately with **RC4** (no IV, symmetric):

```
rc4_key = aesKey || LE32(methodIdx)          // aesKey bytes (16 B in Epoch A,
                                             // 32 B in Epoch B) followed by the
                                             // 32-bit method index, little-endian
plain_insns = RC4(rc4_key, stored_blob)
```

The CLI only needs the body key when the store is encrypted. It treats the
store as **plaintext** when `assets/d_shell_data_001` is absent or when the raw
stored blobs already score ≥ 0.6 on the Dalvik first-opcode prologue probe
(`KeyRecovery.verifyPlaintextPrologueStats`, a whitelist of plausible first
opcodes such as `move`, `const`, `invoke`, `iget`, `return`…). In that case no
RC4 step is applied.

> Naming note: the code calls the body key `aesKey` / `aesKeyHex` because it is
> itself derived as an AES key from the config; the actual per-method cipher is
> RC4.

### 3.4 `--aes-key` precedence (CLI)

`--aes-key <hex>` is a **fallback**, not a hard override: `KeyRecovery.recover()`
runs first and, if it returns a key, that key is used; the supplied hex is only
used when recovery yields nothing (and is ignored for plaintext stores). The
`--crack` flag exists but cracking is always on.

---

## 4. Restoring method bodies (`DexRestorer`)

1. Parse the payload dex (`DexParser.parseMethods`): each code item gives
   `methodIdx`, `codeOff` and `insnsSize` (`insns_size` in 16-bit code units,
   i.e. capacity in bytes = `insnsSize * 2`).
2. For every `CodeRecord`:
   * look up `methodIdx` — unknown index → `skipped++`;
   * decrypt with RC4 (`bodyKey || LE32(methodIdx)`) when the store is encrypted;
   * copy `min(blob.size, capacity)` bytes to `codeOff + 16` (right after the
     16-byte `code_item` header);
   * zero-fill any remaining capacity; a size mismatch counts as a `mismatch`.
3. Neutralise shell hooks (below) and rewrite the DEX header checksum/signature
   (`DexChecksum.fix`: SHA-1 over bytes `[32, file_size)` into offset 12,
   Adler-32 over `[12, end)` into offset 8; `file_size` must equal the real
   length).

---

## 5. Neutralising the shell bootstrap hooks (`DptHookStripper`)

DPT injects two things that only resolve at runtime, so both must be removed
from a statically restored dex.

### 5.1 Reflection hook methods

Every packed class gets a synthetic helper:

* `static synthetic <randomName>()V` (flags `ACC_STATIC | ACC_SYNTHETIC`);
* its body is the uniform reflection dance (`Class.forName("…JniBridge")` →
  `getDeclaredMethod("clinit")` → `invoke(null)`) and measures **exactly 75 code
  units (150 bytes)**;
* it is called with an empty argument list from another method of the same
  class via `invoke-static {}` (35c encoding `71 00 <midx16>`), e.g. from the
  rewritten `<clinit>`.

Matching candidates are rewritten **in place** to `return-void` (`0E 00`)
followed by NOPs, keeping code-item offsets and `class_data` untouched. The
strict 150-byte test is deliberate: compiler-generated `static synthetic`
helpers such as `$values()` are shorter and must not be touched (turning one
into `return-void` causes an ART `VerifyError`).

### 5.2 `JniBridge` invokes

The app keeps direct `invoke-static … L…/JniBridge;->clinit()V` (or similar)
calls in class initialisers, but the bridge class only existed in the packed
stub dex. `stripBridgeCalls()`:

* skips a dex that itself defines a class whose descriptor contains
  `JniBridge` (calls into it are legitimate there);
* collects method ids whose declaring class descriptor contains `JniBridge`;
* walks each method's instructions and zeroes every 35c invoke (`opcode`
  `0x6E..0x72`, width `3 + max(0, argCount − 5)` code units) that targets one
  of those ids — again in place, no offsets move.

### 5.3 `DummyJniBridge` (engine utility, currently unused)

`dex/DummyJniBridge.kt` can synthesise a minimal standalone DEX defining a
`public static clinit()V { return-void }` bridge for any package prefix, and
`detectBridge()` finds referenced-but-undefined `…JniBridge` types in restored
dexes. Nothing in the current CLI or Android pipeline calls it — NOPing the
calls is sufficient for the samples seen so far.

---

## 6. Manifest rewrite (`AxmlManifest`, `ArkDexTools`)

`<application>` in a DPT-packed APK points at the shell proxy and carries the
shell's `appComponentFactory`. The unpacker restores it in place on the binary
AXML:

1. **Find the real Application** — `ArkDexTools.discoverRealApplication(null,
   restoredDexes, --application)`:
   * collect classes whose superclass is `android.app.Application` (from each
     payload dex's `class_defs`), filtering names starting with `b2al`,
     `com.qihoo`, `stub`, `ark`, `android.app`, `dpt`;
   * walk down the inheritance chain to the leaves (e.g.
     `bin.mt.signature.KillerApplication` → the app's concrete subclass),
     because the manifest must register the leaf — registering the base crashes
     with `ClassCastException`;
   * pick deterministically when several leaves remain (first dex order, then
     shortest name); `--application` bypasses discovery.
2. **`setApplicationName(manifest, cls)`** — converts `com/x/Y` to `com.x.Y`,
   appends the string to the AXML string pool without re-encoding existing
   strings (new index returned), then either rewrites the existing `name`
   attribute (`rawValue` and typed `data` set to the new index, `dataType =
   0x03` `TYPE_STRING`) or inserts a new `name` attribute into `<application>`.
   String pools with styles (`styleCount != 0`) are rejected.
3. **`removeAttribute(manifest, "application", "appComponentFactory")`** —
   deletes the 20-byte attribute record, decrements the tag's `attrCount`
   (`chunkStart + 0x1C`), subtracts 20 from the tag chunk size and rewrites the
   file length at offset 4.
4. If no real Application is found, `restoreApplication()` removes both
   `android:name` and `appComponentFactory` so the framework falls back to the
   default `Application`.

### Decorative 360 layers (`Fake360Detector`)

DPT repacks sometimes carry decoy Jiagu files. `Fake360Detector.scan()` collects
candidates (entries whose basename contains `jiagu`, or small 1–4095 byte files
whose first 512 bytes mention `NeoArk`, `Art-Jiagu` or `fake 360`) and checks
for real wiring:

* manifest string pool containing `com.qihoo`, `com.stub`, `b2al` or `jiagu`;
* payload dex (Latin-1) containing `jiagu`, `com/stub/`, `com/qihoo`,
  `Lcom/stub` or `Lcom/qihoo`.

Candidates with no wiring are stripped from the rebuilt APK; otherwise they are
kept.

---

## 7. Rebuild & signing (`ApkRebuilder`, `Signer`)

`ApkRebuilder.rebuild()` writes a new ZIP:

* **Dropped:** `assets/OoooooOooo`, `assets/d_shell_data_001`,
  `assets/vwwwwwvwww*`, `assets/OOooooOooo*`, `assets/OooooOOooo`, everything
  under `META-INF/`, all original `classes*.dex` entries, plus any fake-360
  entries passed in `extraDrop`.
* **Manifest** is written first (DEFLATED), then every other retained entry is
  copied. STORED (uncompressed) entries: `resources.arsc`, `res/raw/*`,
  `assets/*`, `META-INF/*.version`; everything else is DEFLATED. Timestamps are
  zeroed.
* **Restored dexes** from `patched_dex/` (`classes.dex`, `classes2.dex`, …, then
  `classesN.dex` numerically) are added DEFLATED.

`Signer` / `signAndDeliver()`:

1. Locate build-tools: `DPT_BUILD_TOOLS`, or the newest `build-tools/*` under
   `ANDROID_HOME` that contains `lib/apksigner.jar`.
2. `zipalign -f -v 4` (skipped with a copy if `zipalign` is missing),
   `apksigner sign --v1-signing-enabled true --v2-signing-enabled true`, then
   `apksigner verify --verbose`.
3. Keystore: `dpt-dumper.jks` generated with `keytool` in the output dir
   (RSA 2048, validity 10000 days, alias `dpt-dumper`, store/key password
   `dptunpack`, DN `CN=DPT-Dumper, OU=Tools, O=DPT-Dumper`).
4. If build-tools are absent, plain `apksigner` (+ optional `zipalign`) on
   `PATH` is used with the same keystore.
5. If no signer works, the rebuilt APK is delivered as-is with an
   `(… output is UNSIGNED)` note.

After success `tidyOutdir()` deletes every intermediate (`unsigned.apk`,
`aligned.apk`, `patched_dex/`, `dpt-dumper.jks`, `.idsig`, logs) and leaves only
`<name>-unpacked.apk` in the output directory.

---

## 8. End-to-end CLI flow (`src/main/kotlin/com/dpt/unpack/Main.kt`)

```
bash run.sh app.apk --mode dpt [-o out] [--aes-key HEX] [--package PKG]
                                [--build-key KEY] [--build-keys-file FILE]
                                [--application com.x.RealApp] [--debug]
```

| UI step | What happens | Main code |
| --- | --- | --- |
| 1 Detect payload | `DptDetector.detect` → payload dexes + `OoooooOooo`; `OoooooOoooParser.parseCandidates`; best layout chosen by insns capacity match | `DptDetector`, `OoooooOoooParser`, `Main.pickBestCandidate` |
| 2 Recover key | `KeyRecovery.recover` (unless plaintext store); prints recovered origin under `--debug` | `KeyRecovery`, `Main.determineAesKey` |
| 3 Restore dex bodies | per payload dex `DexRestorer.restore(...)` → writes `patched_dex/classes*.dex` | `DexRestorer`, `DptHookStripper`, `DexChecksum` |
| 4 Rebuild APK | manifest patch + `Fake360Detector` + `ApkRebuilder.rebuild` + `signAndDeliver` | `AxmlManifest`, `ApkRebuilder`, `Signer` |
| 5 Finalize | SHA-256 card, `tidyOutdir` removes intermediates | `Main.runDptPipeline` |

CLI flags that are **not** implemented today:

* `--inspect` is parsed and passed into the pipeline but never read — the full
  pipeline still runs. Use `--analyze` to only profile the APK.
* `--dump-manifest` returns right after the banner (stub).

The Android app (`android-app/`, `UnpackOrchestrator.unpack`) follows the same
DPT flow with its own UI, but calls `KeyRecovery.recoverByAnalysis()` for body
key recovery and signs with the bundled PKCS#12 key
(`android-app/src/main/assets/appkey.p12`) through `com.android.tools.build:apksig`.

---

## 9. Limitations & known quirks

* `KeyRecovery.recover()` (CLI path) requires the `DPT_UNKNOWN_DATA` symbol and
  `assets/d_shell_data_001`; loaders that hide the symbol or use another config
  entry name are only handled by the engine's `recoverByAnalysis()` cascade,
  which the CLI does not call.
* Auto-recovery only knows the released build keys listed above plus what you
  pass via `--build-key` / `--build-keys-file`.
* Only the first `assets/**/*.so` is inspected for the symbol.
* `looksLikeConfig()` accepts only configs containing `app_name`,
  `jni_cls_name`, `dex_sign` or `risk_check_flags`.
* The strict 150-byte hook body signature is tuned to the observed shell
  version; other sizes are left untouched (and may still crash at runtime).
* `--aes-key` is a fallback, not an override (see §3.4).
* Restored method bodies must keep their original code-item size: a blob larger
  than the code item's capacity is truncated and counted as a mismatch.
* `AxmlManifest.setApplicationName` refuses manifests whose string pool has
  `styleCount != 0`.
* Java 17+ is needed for signing (`keytool` / `java -jar apksigner.jar` from
  the same runtime); `zipalign` is optional.

---

## 10. Source map

| File | Responsibility |
| --- | --- |
| `engine/…/detection/DptDetector.kt` | detect DPT; extract payload dexes (ZIP-in-dex, legacy chain) |
| `engine/…/code/OoooooOoooParser.kt` | code-store layout parser + candidates |
| `engine/…/crack/KeyRecovery.kt` | `recover()` (CLI) and `recoverByAnalysis()` (engine), prologue probes, build keys |
| `engine/…/crypto/DptCrypto.kt` | RC4, HMAC-SHA256 key derivation, AES-CBC config decrypt, IV derivation |
| `engine/…/elf/ElfParser.kt` | ELF32/64 symbol resolver (`DPT_UNKNOWN_DATA`) |
| `engine/…/axml/AxmlStrings.kt` | manifest string-pool extraction (package candidates) |
| `engine/…/restore/DexRestorer.kt` | patch code items in place, checksum fix |
| `engine/…/restore/DptHookStripper.kt` | neutralise hook bodies + `JniBridge` invokes |
| `engine/…/dex/DexParser.kt` | code-item / class_data parsing |
| `engine/…/dex/DummyJniBridge.kt` | optional synthetic bridge dex builder (unused) |
| `engine/…/axml/AxmlManifest.kt` | binary manifest attribute rewrite |
| `engine/…/ark/ArkDexTools.kt` | real Application discovery |
| `engine/…/detection/Fake360Detector.kt` | decorative Jiagu layer detection |
| `engine/…/rebuild/ApkRebuilder.kt` | ZIP rebuild, artifact drop, compression rules |
| `src/main/kotlin/com/dpt/unpack/rebuild/Signer.kt` | zipalign + apksigner wrapper |
| `src/main/kotlin/com/dpt/unpack/Main.kt` | DPT CLI pipeline (`runDptPipeline`, `determineAesKey`, `pickBestCandidate`) |

> **Verification status:** the DPT sources listed above are compiled as part of
> the `:engine` module, but the repository's portable unit tests do **not**
> include a DPT fixture — the DPT integration tests (`IntegrationTest`,
> `KeyDiagnosticTest`) depend on crackme APKs stored on the original author's
> machine and are skipped when those files are absent. Treat this document as
> an accurate description of the implementation, not a claim of per-sample test
> coverage.

---

**Keywords:** DPT Shell unpacker, dpt-shell unpack, DPT unpacker, unpack DPT
Shell APK, `assets/OoooooOooo`, `assets/d_shell_data_001`, `DPT_UNKNOWN_DATA`,
`dpt_crypto`, APK unpacker, dex shell, static APK unpacking, Android reverse
engineering, Fahad / 0xgf-18.
