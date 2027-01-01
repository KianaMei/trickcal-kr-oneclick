# AGENTS.md — Trickcal_OneClick

## Project Overview

Standalone localization, dynamic key derivation, translation memory (TM), packaging, verification, and ADB installation toolkit for **Trickcal: Revive (KR)** (`com.epidgames.trickcalrevive`).
Supports **Ver 10704+ (v3 runtime key derivation & per-file magic)**, **1.6.91–1.6.1127 (v2 static derivation & fixed magic)**, and legacy **1.6.55–1.6.61 (v1 PBKDF2-SHA1)** table ingestion.
Git remote: `origin` -> `https://github.com/KianaMei/trickcal-kr-oneclick.git` (independent repo inside parent workspace `D:\D-code\Trickcal汉化20261008_151704`).

## Directory & File Structure

### Tracked Repository Files
- `trickcal_tool.py` (1,149 lines): Main CLI (`auto-update`, `extract-key`, `export-tm`, `build`, `audit`, `install`, `restore`), ADB device/Kuyo management, TM/TSV loading, glossary deviation checks, and bundle rebuild/audit orchestration.
- `trickcal_crypto.py` (1,013 lines): Core reverse-engineering & codec engine — ELF/Build-ID inspection, v2 static + v3 runtime Unicorn ARM64 key derivation, v1/v2/v3 AES-256-CBC + HMAC-SHA256 cipher, SplitMix64 `text_key_hash`, LZ4BlockArray (MessagePack ext 98), `TXT1`/`TXT2`/`MPDICT` codecs, heuristic table discovery, and UnityFS header inspection.
- `一键工具.bat`: UTF-8 interactive Windows menu wrapping `trickcal_tool.py` (`[1]` `auto-update --install`, `[2]` `auto-update` without install, `[3]` offline `build` with `custom_extra.tsv` + `install`, `[4]` `install`, `[5]` `restore`, `[6]` `audit`; falls back to `C:\Users\%USERNAME%\anaconda3\python.exe` if `python` is not on `PATH`).
- `README.md`: Technical history across 1.6.55 / 1.6.61 / 1.6.91 / 10704+ and user runbook.
- `requirements.txt`: Python 3.10+ deps (`UnityPy>=1.25.0`, `pycryptodome`, `lz4`, `msgpack`, `pyelftools`, `capstone`, `unicorn`, `numpy`).
- `tm/master_tm.json.gz`: Compressed dual-key TM (`ui_by_key`, `ui_by_kr`, `story_by_key`, `story_by_kr`, `meta`). Uncompressed `tm/master_tm.json` is gitignored.
- `names/名字对照表.tsv`: Git-archived glossary (230 entries: 133 `角色`, 9 `地名/组织`, 86 `术语/称谓`, 2 `备注`; UTF-8 without BOM). Parent `..\名字对照表.tsv` (UTF-8 with BOM, currently synced at 230 entries) is authoritative when edited manually.
- `fonts/`: Pre-bundled 4K CJK fonts (`one mobile pop`, `systemfont`); `build` copies top-level files from `--fonts` (default `fonts/`, and `--fonts ""` still falls back to `fonts/`; pass a non-existent path to omit fonts) into `output/Packages/fonts/`.
- `tools/`: Glossary & TM maintenance scripts and seed lists:
  - `build_glossary.py`: Extracts candidate character/term translations from a community author patch.
  - `finalize_glossary.py`: Applies hand-checked `FINAL`/`ALT`/`EN_FIX`/`EXCLUDE`/`CHAR_NO_EN`/`PLACES`/`NOTE` rules and writes `..\名字对照表.tsv`, `..\名字对照表.md`, and `names/名字对照表.tsv`.
  - `rebase_tm.py`: Rebases `tm/master_tm.json.gz` onto a new community author patch and aligns fill-in row names to `名字对照表.tsv`.
  - `names.tsv`, `terms2.txt`, `family_names.txt`: Curated seeds and story-key family mappings used by `build_glossary.py` / `finalize_glossary.py`.
- `custom_extra_*.tsv`: Dated incremental translation batches (e.g., `custom_extra_20261218.tsv`, `custom_extra_20261224.tsv`) plus `custom_extra_10704_我的译文_仅补齐用_勿整份叠加.tsv`. Bare `custom_extra.tsv` is gitignored.
- `.agents/skills/trickcal-oneclick-ops/SKILL.md`: On-demand operational runbook and troubleshooting guide.

### Ignored Runtime / Build Directories
- `cache/`: Derived key cache (`latest_key.json`, historical `key_*.json`).
- `work_pull/`: Pulled `libs/libpa*.so`, `libil2cpp.so`, `live_rw.bin` (dumped `.data+.bss`), `_verify_*.client`, and `orig_table/`.
- `output/` (and archived `output_*/`): Built `Packages/table/...`, `Packages/fonts/...`, `untranslated_ui.tsv`, `untranslated_story.tsv`.
- `backups/`: Pre-install snapshots (`backup_YYYYMMDD_HHMMSS/Packages/...`) and `LATEST.txt` pointer for `restore`.

## Core Architecture & Key Mechanisms

### 1. Dynamic Key Derivation (`trickcal_crypto.py`)
- **v3 (Ver 10704+, default when native crypto `.so` has <6 `q[0-9a-f]{16}` exports)**:
  - Library discovery: `_pull_libpa_candidates()` clears stale `work_pull/libs/*.so` and pulls `.so` files `<= 8 MB` matching `^lib[a-z]{1,4}[0-9a-f]{8,32}\.so$` (prefix is not always `libpa`, e.g., `libpfc466105ae5e4c3e.so`); `find_libpa_in_dir()` verifies both `q[0-9a-f]{16}` `.dynsym` exports and ARMv8 hardware AES instructions (`(word & 0xFFFFFC00) == 0x4E285800`).
  - `libpa*.so` exports only 1 `q[16hex]` (returns 33-slot permuted vtable) + `JNI_OnLoad`; `seed32` is fed in 4x8B chunks into `.bss` at runtime.
  - `locate_key_provider_v3()` parses `.eh_frame_hdr` function bounds, scans `.text` for `movz+movk` building SplitMix64 constant `0x94D049BB133111EB` (`SM_C3`) to find `hash_fn`, finds its callee `hmac_fn` whose body or 1-level `bl` callee (`_uses_hmac_pads`) contains HMAC `ipad(0x36)` & `opad(0x5c)`, and takes `hmac_fn`'s first `bl` target as `key_fn`.
  - `read_live_libpa_rw()` (in `trickcal_tool.py`) locates `libpa`'s offset-`00000000` mapping in `/proc/<pid>/maps` and reads the last writable `PT_LOAD` segment (`.data+.bss`) from `/proc/<pid>/mem` via root `dd iflag=skip_bytes,count_bytes | base64`.
  - `derive_master_key_v3()` maps `PT_LOAD` segments at base `0` into Unicorn ARM64, applies `.rela.dyn` `R_AARCH64_RELATIVE` (type `1027`), overlays `live_rw`, seeds a stack canary at `TPIDR_EL0 + 0x28`, hooks only `.plt` (`plt_lo + 32 + 16 * i` from `.rela.plt`) to stub libc imports (`memcpy`, `memmove`, `__memcpy_chk`, `memset`, `strlen`, `malloc`, `calloc`, `free`; caveat: `do_import()` currently sets local `ret` without writing `UC_ARM64_REG_X0`, harmless while `imports=[]` but needs `mu.reg_write(UC_ARM64_REG_X0, ret)` if a future `key_fn` calls `malloc`/`calloc`/`strlen`), invokes `key_fn(OUT)` (up to 200M insns), and checks `X0 & 1 == 1`.
  - Before caching to `cache/latest_key.json`, `_verify_key_with_phone_table()` pulls the largest `.client` table and confirms round-trip decryption (skipped during offline `--libpa ... --live-rw ...` replay).
- **v2 (Ver 1.6.91–1.6.1127, >=6 `q[16hex]` exports or explicit `--il2cpp --libpa`)**:
  - `analyze_libpa()` + `extract_seed32_from_il2cpp()` + `derive_master_key_v2()` emulates the static seed constructor and `libpa` state machine using `const16 + GNU Build-ID + seed32`.

### 2. Table Encryption, Codecs & Heuristic Discovery
- **Envelope**: `[4B magic] + AES-256-CBC(key=MASTER_KEY, iv=HMAC-SHA256(MK, "iv:" + TextAsset.m_Name)[:16], pkcs7(plaintext))`.
  - v3 magic: `HMAC-SHA256(MK, "check:" + TextAsset.m_Name)[:4]`.
  - v2 magic: `HMAC-SHA256(MK, "check")[:4]`.
  - `magic_mode_of()` auto-detects v3 vs v2 so rebuilds preserve the original envelope mode.
- **UI table (`TXT2`)**: `prefix (header) + u32(outer_len) + LZ4BlockArray(ext 98, 64KB LZ4HC-9 chunks) -> msgpack bin("TXT2" + u32 count + u32 ver + u64 hashes[count] + u32 val_offs[count+1] + UTF-16LE pool)`.
  - `parse_ui_plaintext()` dynamically locates `outer_len` in offsets `16..48` (`off + 4 + olen == len(pt)` + MessagePack array tag in `0x92..0x95, 0xDC, 0xDD`) and also supports `TXT1` / `MPDICT`.
  - Key hashes use `text_key_hash(key_str, mk)` (SplitMix64 seeded by `HMAC-SHA256(MK, "text-key")[:16]`).
  - Matching precedence in `rebuild_ui_bundle()`: `extra_by_hash` > `extra_by_kr` > `extra_by_key` > `ui_by_kr` > `ui_by_key` (re-hashed under current `MASTER_KEY`).
- **Paged story (`table/paged/*`)**: Multiple `TextAsset` pages (each `LZ4BlockArray -> msgpack dict`) plus `*Index*` assets.
  - Matching precedence in `rebuild_paged_bundle()`: `extra_by_key` > `extra_by_kr` > `story_by_key` > `story_by_kr`.
  - Any `TextAsset` whose `m_Name` contains `"Index"` is strictly untouched; only pages with changed entries are re-encoded and re-encrypted.
- **TM loading & ingestion (`load_tm` / `cmd_export_tm`)**: Defaults to `tm/master_tm.json.gz` (gzip level 6) and transparently falls back between `.json` and `.json.gz` if only one exists. `export-tm` supports four ingestion sources: `--legacy-kr` (v1 PBKDF2 `MPDICT`/`TXT1` into `ui_by_key`), `--orig-ui` + `--patch-ui` (re-hashes `ui_by_key` to refresh CJK values and populates `ui_by_kr`), `--patch-paged` (+ optional `--orig-paged`, into `story_by_key`/`story_by_kr`), and `--tsv` (`nargs="*"`; like `build`/`auto-update --extra`, multiple TSVs are applied left-to-right with later files winning).
- **Auto-discovery (`auto_discover_tables`)**: Never hardcodes obfuscated filenames; scans descending by file size to identify UI table (`*.client` > 500 KB, `TXT2`, `count > 20,000`) and paged story (`paged/*` > 2 MB, `> 500` TextAssets with any non-`Index` asset in `tas[:5]` decrypting to a dict).

### 3. ADB & Device Environment (`trickcal_tool.py`)
- Supports **Kuyo virtual space** (`/sdcard/Android/data/org.kuyo.game/Android/data/com.epidgames.trickcalrevive/files`, libs at `/data/user/0/org.kuyo.game/virtual/data/app/com.epidgames.trickcalrevive/lib/arm64`) and **standard Android** install; auto-selects device containing `Packages/` or respects `--serial` / `ANDROID_SERIAL`.
- `ensure_game_not_running()` kills Kuyo game PIDs via `kill -9` only when `adb_is_root()` is true (`adb root`), then falls back to `am force-stop` (which cannot terminate processes inside Kuyo); on `su`-only devices without `adb root`, close Trickcal manually before `install`/`restore`.
- `cmd_auto_update()` deletes and re-pulls the entire `work_pull/orig_table/` (~60 MB) before `build` so stale table files from older versions never interfere with `auto_discover_tables()`. However, `cmd_build()` does **not** clear `output/Packages/table/` before writing newly rotated filenames; remove stale files from `output/Packages/table/` across game versions so `cmd_install()` (which walks all of `output/Packages/`) does not push old-version tables.
- `cmd_install()` selectively backs up only the device files matching `output/Packages` into `backups/backup_YYYYMMDD_HHMMSS/Packages/` (updating `backups/LATEST.txt`) before pushing; `cmd_restore()` delegates back to `cmd_install(..., no_backup=True)`.
- `adb_push_with_perms()` aligns `chown` to target directory `uid:gid`, sets `chmod 660`, and verifies device-side `md5sum` against local MD5.

## Strict Invariants & Constraints

1. **UnityFS Preservation**: Always save modified bundles with `env.file.save(packer="original")` to preserve `UnityFS v8` / `6000.3.13f1` / `flags=0x243`. **Never** use `packer="lz4"` (corrupts flags to `0xc2`). `audit_packages()` fails if `flags != 0x243` or any page errors.
2. **No Hardcoded Offsets, Keys, or Table Filenames**: Every update rotates `MASTER_KEY`, native crypto `.so` name/addresses, and obfuscated table filenames. Keep `trickcal_crypto.py` / `trickcal_tool.py` fully dynamic.
   - **Known `tools/` script caveats**:
     - `tools/build_glossary.py` (sets `TOOL` only), `tools/finalize_glossary.py`, and `tools/rebase_tm.py` compute `dirname(dirname(__file__))` as parent `ROOT` and `TOOL = os.path.join(ROOT, "Trickcal_OneClick")` (leftover from when they lived in the parent directory): `ROOT` resolves to `Trickcal_OneClick/` instead of its parent (affecting `..\名字对照表.tsv`/`.md`), and `TOOL` resolves to non-existent `Trickcal_OneClick\Trickcal_OneClick`. Fix `TOOL = os.path.dirname(HERE)` / `ROOT = os.path.dirname(TOOL)` before running them.
     - `tools/build_glossary.py` and `tools/rebase_tm.py` also hardcode 10704 filenames (`f3480ad8d009da8fa.client` / `paged/t3c64b81c5973313d`) in `load()` and read `cache/latest_key.json` via string split on `'"master_key": "'`. Replace `load()` with `tc.auto_discover_tables()` (or updated filenames) before running against post-10704 patches. (`rebase_tm.py` also optionally loads `tools/tm_grams.pkl` if present and applies `HONORIFIC` rules with an `엘프` guard for `요정`/`정령`; in `finalize_glossary.py`, `EXCLUDE` and `PLACES` use `.split()`, so use explicit set literals for space-containing Korean terms.)
3. **v3 Runtime Prerequisite**: `extract-key` / `auto-update` (v3) requires a rooted device (`adb root` or `su`) with Trickcal actively running at the main lobby so runtime `.bss` seeds are populated.
4. **Glossary & TM Discipline**:
   - Follow `..\名字对照表.tsv` (fallback `names/名字对照表.tsv`; `load_glossary()` reads with `utf-8-sig` so both BOM and non-BOM work) strictly (community author `如日然人` convention). Do not use the `其他写法` column for new translations, and do not invent transliterations for unlisted names. `names_missing()` checks `角色` and `地名/组织` entries with homonym guards for `나타` and `오르`.
   - Do **not** wholesale-overlay `custom_extra_10704_我的译文_仅补齐用_勿整份叠加.tsv` onto author-translated lines.
   - Preserve `<...>` rich-text tags and format placeholders. Keep TSV cells single-line with escaped `\n`/`\r`; `load_tsv_overrides()` unescapes them and `match_newline_style()` restores literal `\n` vs real newline per original row.
   - `load_tsv_overrides()` accepts both 3-col (`key_or_hash\tkorean\tchinese`) and 5-col (`kr|scen|story\tkey\tkr\tbefore\tafter`) formats, skipping empty/`cn == kr` rows and indexing `by_kr` only when Korean text contains Hangul (`KOR_RE`). Because it opens files with `encoding="utf-8"` (not `utf-8-sig`) and skips row 0 only when `cols[0]` is in `("表", "key", "hash", "id", "键")`, override TSVs must be saved **UTF-8 without BOM** and use `key\tkorean\tchinese` as the header (not `untranslated_ui.tsv`'s raw `key_or_hash` header, which would otherwise be imported as `by_key["key_or_hash"] = "chinese"`). When merging via `export-tm --tsv`, 64-bit `0x...` hashes are intentionally not stored in TM (hashes rotate per update; those UI rows persist via `by_kr`), named keys overwrite `story_by_key` (if already present or containing `Ep`/`Scenario`/`Story`) or `ui_by_key`, and `by_kr` uses `.setdefault()` (preserves existing author translations).

## Recent Git History & Workspace State (as of 2027-01-02)

- **Committed History (`main...origin/main` clean at `5135f78`)**:
  - `3642c83` (2026-11-28): Initial release (1.6.91+ one-click tool, TM, 4K fonts).
  - `80c79f3` (2026-12-13): Ver 10704 support — v3 runtime Unicorn key derivation, per-file magic, full `table/` pull, multi-device `--serial`.
  - `1650d1b` (2026-12-13): Added `match_newline_style()` and merged 3,525 Ver 10704 strings into TM.
  - `2f12510` (2026-12-13): Rebased TM onto 2026-12-10 `如日然人` patch; added `names/名字对照表.tsv`, `tools/*`, and `names_missing()` build-time checks; restored 5 rows with missing placeholders.
  - `aefb6c3` (2026-12-21): Nightly sync adding `AGENTS.md`, `custom_extra_20261218.tsv` (2,045 lines), and updated `tm/master_tm.json.gz`.
  - `10d2409` (2026-12-25): Nightly sync committing `_uses_hmac_pads()` in `trickcal_crypto.py` (1-level `bl` callee check for 2026-12-24 `libpfc466105ae5e4c3e.so`), `custom_extra_20261224.tsv` (2,042 lines), updated `tm/master_tm.json.gz` (`2026-12-24T19:10:23`: `ui_by_key=63,041`, `ui_by_kr=59,322`, `story_by_key=261,835`, `story_by_kr=239,491`), expanded `AGENTS.md`, and `.agents/skills/trickcal-oneclick-ops/SKILL.md`.
  - `02dc369`..`5135f78` (2026-12-26 to 2027-01-01, 7 doc-only nightly syncs): Refined `AGENTS.md` and `.agents/skills/trickcal-oneclick-ops/SKILL.md` with library discovery criteria, `export-tm --tsv` / `--extra` merge order, UTF-8 no-BOM requirement, `ensure_game_not_running()` Kuyo/root caveat, `tools/` path & hardcoded-filename caveats, offline `--live-rw` replay verification skip, `--fonts ""` fallback, stale `output/Packages/table/` cleanup across versions, PLT stub stride (`plt_lo + 32 + 16 * i`), and `parse_ui_plaintext()` / `auto_discover_tables()` edge cases.
- **Current Runtime Artifacts (gitignored)**:
  - `cache/latest_key.json`: Verified `v3-live-emu` key for `libpfc466105ae5e4c3e.so` (`hash_fn=0x5b7d0`, `hmac_fn=0x51f80`, `key_fn=0x54db0`, `rw_vaddr=0x9a320`, `imports=[]`, verified against `_verify_fa0928eb2103a00b8.client`).
  - `output/`: Built 2026-12-24 patch (`fa0928eb2103a00b8.client` / `paged/t548f90a4c287e423`); `untranslated_ui.tsv` and `untranslated_story.tsv` both have 0 remaining rows.
  - `backups/LATEST.txt`: Points to `backups/backup_20261224_190453`.
