---
name: trickcal-oneclick-ops
description: >-
  Operational runbook and troubleshooting guide for Trickcal_OneClick: extracting
  v3 runtime MASTER_KEY via Unicorn, rebuilding and auditing TXT2/paged UnityFS v8
  localization patches, translating untranslated TSVs, rebasing TM from community
  patches, updating the name glossary, and debugging new libpa*.so updates. Use
  when updating Trickcal KR patches, working with trickcal_tool.py /
  trickcal_crypto.py / tools/*, or troubleshooting key derivation or ADB install.
---

# Trickcal_OneClick Operations & Troubleshooting Runbook

Run all commands from `D:\D-code\Trickcal汉化20261008_151704\Trickcal_OneClick` (Python 3.10+, `pip install -r requirements.txt`).
Pass `--serial <device_id>` or set `ANDROID_SERIAL` when multiple ADB devices are connected.

## 1. Post-Update Full Pipeline (`auto-update`)

1. Update Trickcal KR in Kuyo (or standard install) and enter the **main lobby**. Leave the game **running** (v3 key derivation reads runtime `.data+.bss` from `/proc/<pid>/mem` via root).
2. Run:
   - Extract key + build + audit + install:
     `python trickcal_tool.py auto-update --install`
   - Extract key + build + audit only (to translate new strings first):
     `python trickcal_tool.py auto-update`
3. Verify:
   - `cache/latest_key.json` has `"verify": {"verified": true, ...}`
   - `audit_packages()` reports `"ok": true`, `"unity_flags": "0x243"`, `"errors": 0`.
   - When updating to a newer game version whose obfuscated table filenames rotated, clear old files under `output/Packages/table/` beforehand (`cmd_build()` does not delete stale files there, and `install` pushes everything under `output/Packages/`).

## 2. Translate New Strings & Merge into TM

1. Inspect `output/untranslated_ui.tsv` (`key_or_hash\tkorean\tchinese`) and `output/untranslated_story.tsv` (`key\tkorean\tchinese`).
2. Translate column 3 strictly following `..\名字对照表.tsv` (fallback `names/名字对照表.tsv`):
   - Keep `<...>` tags and format placeholders intact.
   - Escape newlines as literal `\n` (never raw newlines or Tabs inside cells).
   - Save combined batch as `custom_extra_<YYYYMMDD>.tsv` in **UTF-8 without BOM** with header `key\tkorean\tchinese` (`load_tsv_overrides()` opens with `encoding="utf-8"` and skips row 0 only for `("表", "key", "hash", "id", "键")`, so a BOM or raw `key_or_hash` header from `untranslated_ui.tsv` will not be skipped cleanly).
3. Rebuild offline & verify (copies `fonts/` into `output/Packages/fonts/` and runs full `audit_packages()` automatically):
   ```powershell
   python trickcal_tool.py build --orig-table work_pull/orig_table --extra custom_extra_<YYYYMMDD>.tsv
   ```
   Multiple TSVs can be passed to `--extra` (or `export-tm --tsv`), applied left-to-right so later files win on duplicates. To emit tables without fonts, pass a non-existent path such as `--fonts NONE` (`--fonts ""` still falls back to `fonts/`). Check `untranslated_kr` == 0 and review `name_deviations` / `name_dev_top`.
4. Install & verify MD5 on device:
   ```powershell
   python trickcal_tool.py install --packages output/Packages
   ```
5. After in-game verification, merge permanently into `tm/master_tm.json.gz`:
   ```powershell
   python trickcal_tool.py export-tm --tsv custom_extra_<YYYYMMDD>.tsv
   ```
   Note: `export-tm --tsv` skips 64-bit `0x...` hash keys (those UI lines persist in TM via `ui_by_kr`/`story_by_kr`) and uses `.setdefault()` for `by_kr` so existing author translations are not overwritten; named keys (`story_by_key` / `ui_by_key`) do overwrite.

## 3. Rebase TM from Community Patch & Update Glossary

1. **Pre-flight fixes required in `tools/`**:
   - **Path resolution bug**: `tools/build_glossary.py`, `tools/finalize_glossary.py`, and `tools/rebase_tm.py` compute `ROOT = dirname(dirname(__file__))` and `TOOL = os.path.join(ROOT, "Trickcal_OneClick")`, causing `ROOT` to point to `Trickcal_OneClick/` (instead of its parent containing `..\名字对照表.tsv`/`.md`) and `TOOL` to point to non-existent `Trickcal_OneClick\Trickcal_OneClick`. Fix `TOOL = os.path.dirname(HERE)` and `ROOT = os.path.dirname(TOOL)` before running.
   - **Hardcoded filenames & key parsing**: `tools/build_glossary.py` and `tools/rebase_tm.py` hardcode 10704 table names (`f3480ad8d009da8fa.client` / `paged/t3c64b81c5973313d`) in `load()` and parse `cache/latest_key.json` via string split on `'"master_key": "'`. Update `load()` to use `tc.auto_discover_tables()` (or the new patch's filenames) before running on newer game versions.
2. Rebase TM onto a new `如日然人` patch:
   ```powershell
   python tools/rebase_tm.py "<patch_dir>\Packages"
   ```
3. Regenerate glossary when new characters/terms appear:
   - Extract candidates: `python tools/build_glossary.py "<patch_dir>\Packages" tools/glossary_auto.tsv`
   - Record approved renderings in `tools/finalize_glossary.py` (`FINAL`, `ALT`, `EN_FIX`, `CHAR_NO_EN`, `PLACES`, `NOTE`; note `EXCLUDE` and `PLACES` currently use `.split()`, so use explicit set literals for space-containing Korean terms)
   - Generate `..\名字对照表.tsv`, `..\名字对照表.md`, and `names/名字对照表.tsv`:
     `python tools/finalize_glossary.py`
4. Rebuild and audit (`build` + `audit`).

## 4. Audit & Rollback

- Standalone integrity audit:
  `python trickcal_tool.py audit --packages output/Packages`
- Restore most recent pre-install backup (tracked by `backups/LATEST.txt`):
  `python trickcal_tool.py restore`
- Restore a specific backup:
  `python trickcal_tool.py restore --backup backups/backup_<YYYYMMDD_HHMMSS>`
- **Kuyo process-stop caveat (`ensure_game_not_running`)**: `kill -9` is only executed when `adb_is_root()` is true (`adb root`). On `su`-only devices without `adb root`, `am force-stop` cannot kill processes inside Kuyo — close Trickcal manually inside Kuyo before `install` / `restore` (or run `adb root`).

## 5. Debugging `libpa*.so` / v3 Key Derivation Failures

When a game update breaks `extract-key`, replay offline without ADB using saved `work_pull/libs/lib*.so` and `work_pull/live_rw.bin`:
```powershell
python trickcal_tool.py extract-key --libpa work_pull/libs/<lib>.so --live-rw work_pull/live_rw.bin
```
Note: offline `--live-rw` replay skips `_verify_key_with_phone_table()` (writes `cache/latest_key.json` without a `verify` block); validate the derived key against pulled tables via `python trickcal_tool.py audit --packages output/Packages` or `build --orig-table work_pull/orig_table`.

0. **Library not detected (`_pull_libpa_candidates` / `find_libpa_in_dir`)**:
   - `_pull_libpa_candidates()` only pulls `.so` files `<= 8 MB` matching `^lib[a-z]{1,4}[0-9a-f]{8,32}\.so$` (e.g., `libpfc466105ae5e4c3e.so`). Check device `lib/arm64` if the naming scheme or file size changed.
   - `find_libpa_in_dir()` requires at least one `q[0-9a-f]{16}` `.dynsym` export AND ARMv8 hardware AES instructions (`(word & 0xFFFFFC00) == 0x4E285800`).
1. **Live memory dump fails (`read_live_libpa_rw`)**:
   - Confirm Trickcal is running at the main lobby (`pidof com.epidgames.trickcalrevive`), `libpa` has an offset-`00000000` entry in `/proc/<pid>/maps`, and device `dd` supports `iflag=skip_bytes,count_bytes`.
2. **Key provider not found (`locate_key_provider_v3`)**:
   - Check if `SM_C3` (`0x94D049BB133111EB`) is loaded via literal pool / `.rodata` instead of `movz+movk`.
   - Check call depth between `hash_fn` -> `hmac_fn` -> `0x36`/`0x5c` pads (`_uses_hmac_pads` currently checks depth 0 and depth 1; extend if further outlined).
   - Check if `key_fn` is no longer the first `bl` inside `hmac_fn`.
3. **Unicorn emulation error (`derive_master_key_v3`)**:
   - Missing libc import (`取密钥函数用到了未模拟的外部函数 <name>`): add the import handler in `do_import()` inside `derive_master_key_v3()`. Also note `do_import()` currently sets local `ret` without writing `mu.reg_write(UC_ARM64_REG_X0, ret)`; add that write if a future `key_fn` relies on return values from `malloc`/`calloc`/`strlen`.
   - PLT stub layout mismatch: `.rela.plt` entries are mapped to `plt_lo + 32 + 16 * i`; update the stride/offset if a future linker/BTI build changes ARM64 PLT entry size.
   - Return value `X0 & 1 == 0`: game was not yet at main lobby when `live_rw.bin` was dumped, or `.bss` readiness state changed.
4. **Round-trip decryption fails (`_verify_key_with_phone_table`)**:
   - Inspect first 4 bytes of `TextAsset.m_Script` to check whether magic/IV HMAC labels (`"check:"`, `"iv:"`, `"text-key"`) or envelope layout changed.
5. **Table auto-discovery or `TXT2` parse fails (`auto_discover_tables` / `parse_ui_plaintext`)**:
   - `parse_ui_plaintext()` matches MessagePack array tag `pt[off + 4] in (0x92, 0x93, 0x94, 0x95, 0xDC, 0xDD)` (fixarray 2..5 or array16/32); extend with `0x96..0x9F` if a future UI table spans 6..15 LZ4 chunks.
   - `auto_discover_tables()` inspects only `tas[:5]` when validating non-`Index` paged story assets; expand the slice if more than 5 `Index` assets precede data pages.
