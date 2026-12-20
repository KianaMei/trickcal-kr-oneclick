# AGENTS.md — Trickcal_OneClick

## Project Overview

Standalone localization, dynamic key derivation, translation memory (TM), packaging, and ADB installation toolkit for Trickcal: Revive (KR), supporting Ver 10704+ (v3 runtime key derivation) and 1.6.91 (v2 static derivation).

## Structure & Key Modules

- `trickcal_tool.py` & `一键工具.bat`: CLI & interactive menu for `auto-update --install`, pulling `libpa*.so` / `Packages/table`, building patches, verifying round-trip decryption, and restoring backups.
- `trickcal_crypto.py`: Dynamic key derivation (`derive_master_key_v3` via Unicorn ARM64 emulation of runtime `.data+.bss` from `libpa*.so`), per-file magic/IV HMAC-SHA256, `TXT2` / `paged/` codec, and UnityFS packaging.
- `tm/master_tm.json.gz`: Compressed dual-key TM (plaintext key -> zh + Korean source -> zh) resilient to `MASTER_KEY` rotation.
- `names/名字对照表.tsv`: Git-archived glossary copy (root `..\名字对照表.tsv` is authoritative when edited manually).
- `tools/`: Glossary and TM maintenance scripts (`build_glossary.py`, `finalize_glossary.py`, `rebase_tm.py`).
- `fonts/`, `cache/latest_key.json`, `backups/`, `work_pull/`, `output/`: 4K CJK fonts, cached derived key, device backups, pulled binaries/tables, and built `Packages/` + `untranslated_*.tsv`.

## Invariants & Recent State

- UnityFS saves **must** use `UnityPy` `save(packer="original")` to preserve `UnityFS v8` / `6000.3.13f1` / `flags=0x243` (never `packer="lz4"`).
- Character/place/title translations follow `名字对照表.tsv` (如日然人 convention); do not invent transliterations for unlisted names.
- v3 key derivation requires the game running at the main lobby on a rooted device (`adb shell su` / root) and performs round-trip decryption verification before caching.
- Recent state: 3 unpushed local commits (`2f12510` rebase onto 12/10 pack + glossary checks, `1650d1b` 10704 TM merge, `80c79f3` v3 Unicorn derivation) plus local updates in `tm/master_tm.json.gz` and `custom_extra_20261218.tsv`.
