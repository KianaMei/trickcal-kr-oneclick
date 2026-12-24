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

## 2. Translate New Strings & Merge into TM

1. Inspect `output/untranslated_ui.tsv` (`key_or_hash\tkorean\tchinese`) and `output/untranslated_story.tsv` (`key\tkorean\tchinese`).
2. Translate column 3 strictly following `..\名字对照表.tsv` (fallback `names/名字对照表.tsv`):
   - Keep `<...>` tags and format placeholders intact.
   - Escape newlines as literal `\n` (never raw newlines or Tabs inside cells).
   - Save combined batch as `custom_extra_<YYYYMMDD>.tsv`.
3. Rebuild offline & verify:
   ```powershell
   python trickcal_tool.py build --orig-table work_pull/orig_table --extra custom_extra_<YYYYMMDD>.tsv
   ```
   Check `untranslated_kr` == 0 and review `name_deviations` / `name_dev_top`.
4. Install & verify MD5 on device:
   ```powershell
   python trickcal_tool.py install --packages output/Packages
   ```
5. After in-game verification, merge permanently into `tm/master_tm.json.gz`:
   ```powershell
   python trickcal_tool.py export-tm --tsv custom_extra_<YYYYMMDD>.tsv
   ```

## 3. Rebase TM from Community Patch & Update Glossary

1. **Check hardcoded filenames first**: `tools/build_glossary.py` and `tools/rebase_tm.py` currently hardcode 10704 table names (`f3480ad8d009da8fa.client` / `paged/t3c64b81c5973313d`) in `load()`. Update `load()` to use `tc.auto_discover_tables()` (or the new patch's filenames) before running on newer game versions.
2. Rebase TM onto a new `如日然人` patch:
   ```powershell
   python tools/rebase_tm.py "<patch_dir>\Packages"
   ```
3. Regenerate glossary when new characters/terms appear:
   - Extract candidates: `python tools/build_glossary.py "<patch_dir>\Packages" tools/glossary_auto.tsv`
   - Record approved renderings in `tools/finalize_glossary.py` (`FINAL`, `ALT`, `EN_FIX`, `CHAR_NO_EN`, `PLACES`, `NOTE`)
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

## 5. Debugging `libpa*.so` / v3 Key Derivation Failures

When a game update breaks `extract-key` (can replay offline using saved `work_pull/libs/libpa*.so` and `work_pull/live_rw.bin` via `python trickcal_tool.py extract-key --libpa <so> --live-rw work_pull/live_rw.bin`):

1. **Key provider not found (`locate_key_provider_v3`)**:
   - Check if `SM_C3` (`0x94D049BB133111EB`) is loaded via literal pool / `.rodata` instead of `movz+movk`.
   - Check call depth between `hash_fn` -> `hmac_fn` -> `0x36`/`0x5c` pads (`_uses_hmac_pads` currently checks depth 0 and depth 1; extend if further outlined).
   - Check if `key_fn` is no longer the first `bl` inside `hmac_fn`.
2. **Unicorn emulation error (`derive_master_key_v3`)**:
   - Missing libc import (`取密钥函数用到了未模拟的外部函数 <name>`): add the import handler in `do_import()` inside `derive_master_key_v3()`.
   - Return value `X0 & 1 == 0`: game was not yet at main lobby when `live_rw.bin` was dumped, or `.bss` readiness state changed.
3. **Round-trip decryption fails (`_verify_key_with_phone_table`)**:
   - Inspect first 4 bytes of `TextAsset.m_Script` to check whether magic/IV HMAC labels (`"check:"`, `"iv:"`, `"text-key"`) or envelope layout changed.
