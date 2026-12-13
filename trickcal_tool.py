#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
trickcal_tool.py — Trickcal: Revive (韩服) 一键汉化更新、密钥提取、翻译记忆、打包、自检与手机安装工具

支持子命令:
  auto-update   游戏更新后全自动流水线：拉取手机新版 -> 逆向密钥 -> 重建补丁 -> 自检 -> (可选)安装
  extract-key   从本地或手机的 libil2cpp.so + libpa*.so 自动提取 MASTER_KEY
  export-tm     从原版+汉化包提取/合并译文到翻译记忆库 (tm/master_tm.json)
  build         离线从原版表 + 翻译记忆 + 可选补充翻译 TSV 重建新版补丁并全量自检
  audit         全面体检指定补丁包（加密魔数、UnityFS 标志、逐行逐页解密完整度、覆盖率）
  install       备份手机原文件 -> 推送补丁到手机 Kuyo/标准目录 -> 设权限 -> 验 MD5
  restore       一键把备份的原版文件推回手机
"""

import argparse
import collections
import datetime
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from typing import Dict, List, Optional, Tuple

import msgpack
import UnityPy

import trickcal_crypto as tc

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

TOOL_DIR = os.path.dirname(os.path.abspath(__file__))
TM_DEFAULT = os.path.join(TOOL_DIR, "tm", "master_tm.json.gz")
KEY_CACHE = os.path.join(TOOL_DIR, "cache", "latest_key.json")
WORK_PULL_DIR = os.path.join(TOOL_DIR, "work_pull")
BACKUPS_DIR = os.path.join(TOOL_DIR, "backups")
OUTPUT_DIR = os.path.join(TOOL_DIR, "output")

KOR_RE = re.compile(r"[\uac00-\ud7a3]")
HAN_RE = re.compile(r"[\u4e00-\u9fff]")

# 手机上 Kuyo 虚拟空间与标准安装的候选路径
PHONE_KUYO_APP = "/data/user/0/org.kuyo.game/virtual/data/app/com.epidgames.trickcalrevive"
PHONE_KUYO_FILES = "/sdcard/Android/data/org.kuyo.game/Android/data/com.epidgames.trickcalrevive/files"
PHONE_STD_FILES = "/sdcard/Android/data/com.epidgames.trickcalrevive/files"
GAME_PKG = "com.epidgames.trickcalrevive"

# 多台设备同时连着 adb 时，用 --serial 或环境变量 ANDROID_SERIAL 指定目标
ADB_SERIAL = os.environ.get("ANDROID_SERIAL", "").strip()


# =============================================================================
# ADB 工具函数
# =============================================================================

def run_adb(args: List[str], check: bool = True) -> str:
    cmd = ["adb"] + (["-s", ADB_SERIAL] if ADB_SERIAL else []) + args
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and p.returncode != 0:
        raise RuntimeError(f"ADB 命令失败: {' '.join(cmd)}\nstdout: {p.stdout}\nstderr: {p.stderr}")
    return p.stdout.strip()


def adb_serials() -> List[str]:
    out = run_adb(["devices"])
    return [l.split()[0] for l in out.splitlines()[1:] if "\tdevice" in l]


def adb_is_root() -> bool:
    return run_adb(["shell", "id -u"], check=False).strip().endswith("0")


def adb_root_shell(script: str) -> str:
    """以 root 执行一段 shell（本机 adb 已是 root 时直接执行，否则套 su -c）。"""
    if adb_is_root():
        return run_adb(["shell", script])
    return run_adb(["shell", "su -c " + __import__("shlex").quote(script)])


def detect_phone_env(select_serial: Optional[str] = None) -> dict:
    """自动检测已连接设备以及 Trickcal 安装模式（Kuyo 虚拟环境 或 系统直装）。

    连着多台设备时：优先 --serial / ANDROID_SERIAL 指定的那台；否则自动挑能看到游戏目录的那台。
    """
    global ADB_SERIAL
    if select_serial:
        ADB_SERIAL = select_serial
    if not ADB_SERIAL:
        devs = adb_serials()
        if not devs:
            raise RuntimeError("未检测到已连接的 ADB 设备，请连接手机并开启 USB/无线调试。")
        if len(devs) > 1:
            picked = None
            for d in devs:
                ADB_SERIAL = d
                if run_adb(["shell", f"[ -d '{PHONE_KUYO_FILES}/Packages' ] || [ -d '{PHONE_STD_FILES}/Packages' ] && echo YES || echo NO"], check=False).strip() == "YES":
                    picked = d
                    break
            ADB_SERIAL = picked or devs[0]
            if not picked:
                print(f"[提示] 连着 {len(devs)} 台设备，都没找到游戏目录，默认使用 {ADB_SERIAL}（可用 --serial 指定）。")
        else:
            ADB_SERIAL = devs[0]

    # 优先检查 Kuyo 路径
    kuyo_ok = run_adb(["shell", f"[ -d '{PHONE_KUYO_FILES}/Packages' ] && echo YES || echo NO"])
    if kuyo_ok == "YES":
        lib_dir = f"{PHONE_KUYO_APP}/lib/arm64"
        return {
            "device": ADB_SERIAL,
            "mode": "kuyo",
            "files_dir": PHONE_KUYO_FILES,
            "packages_dir": f"{PHONE_KUYO_FILES}/Packages",
            "lib_dir": lib_dir,
        }

    std_ok = run_adb(["shell", f"[ -d '{PHONE_STD_FILES}/Packages' ] && echo YES || echo NO"])
    if std_ok == "YES":
        apk_path = run_adb(["shell", f"pm path {GAME_PKG} | head -n 1"], check=False)
        app_dir = os.path.dirname(apk_path.replace("package:", "").strip()) if "package:" in apk_path else ""
        return {
            "device": ADB_SERIAL,
            "mode": "standard",
            "files_dir": PHONE_STD_FILES,
            "packages_dir": f"{PHONE_STD_FILES}/Packages",
            "lib_dir": f"{app_dir}/lib/arm64" if app_dir else "",
        }

    raise RuntimeError("手机上未找到 Trickcal 的 Packages 目录（既不在 Kuyo 也不在标准 Android/data 下）。")


def md5_file(path: str) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def game_pids() -> List[str]:
    out = run_adb(["shell", f"pidof {GAME_PKG} || true"], check=False)
    return sorted({p.strip() for p in out.split() if p.strip()}, key=lambda s: int(s) if s.isdigit() else 0)


def ensure_game_not_running() -> None:
    pids = game_pids()
    if pids:
        print(f"[警告] 检测到 Trickcal 正在运行 (pid {','.join(pids)})，正在结束游戏进程以避免文件占用...")
        # Kuyo 里的游戏不在系统 pm 里，am force-stop 管不到；有 root 就直接按 pid 结束（不影响 Kuyo 本身）
        if adb_is_root():
            adb_root_shell("for p in $(pidof com.epidgames.trickcalrevive); do kill -9 $p; done; sleep 1")
        run_adb(["shell", f"am force-stop {GAME_PKG} || true"], check=False)
        if game_pids():
            raise RuntimeError("无法结束游戏进程，请手动关闭游戏后重试。")


def read_live_libpa_rw(env: dict, libpa_name: str) -> Tuple[bytes, int, int]:
    """从正在运行的游戏进程里只读出 libpa 的可写段(.data+.bss)。

    v3 取密钥需要它：种子、摘要等只在运行时存在于 libpa 的 .bss 中。需要 root。
    返回 (数据, 段起始 vaddr, pid)。
    """
    pids = game_pids()
    if not pids:
        raise RuntimeError("游戏没有在运行。v3 取密钥需要游戏已启动并进入主界面（种子在运行时才会生成），请先打开游戏。")
    if not adb_is_root():
        probe = adb_root_shell("id -u")
        if not probe.strip().endswith("0"):
            raise RuntimeError("需要 root 权限读取游戏进程内存（adb root 或给 adb shell 授予 su）。")

    from elftools.elf.elffile import ELFFile
    with open(os.path.join(env["_libpa_local"]), "rb") as f:
        elf = ELFFile(f)
        rw = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD" and int(s["p_flags"]) & 2]
        if not rw:
            raise RuntimeError("libpa 没有可写段")
        seg = rw[-1]
        vaddr, memsz = int(seg["p_vaddr"]), int(seg["p_memsz"])

    for pid in pids:
        maps = adb_root_shell(f"cat /proc/{pid}/maps")
        base = None
        for line in maps.splitlines():
            if libpa_name in line and line.split()[2] == "00000000":
                base = int(line.split("-", 1)[0], 16)
                break
        if base is None:
            continue
        off = base + vaddr
        b64 = adb_root_shell(f"dd if=/proc/{pid}/mem bs=4096 iflag=skip_bytes,count_bytes skip={off} count={memsz} 2>/dev/null | base64")
        import base64 as _b64
        blob = _b64.b64decode("".join(b64.split()))
        if len(blob) != memsz:
            raise RuntimeError(f"读取进程 {pid} 的 libpa 数据段不完整: {len(blob)}/{memsz}")
        return blob, vaddr, int(pid)
    raise RuntimeError(f"在游戏进程 {pids} 的内存映射里没有找到 {libpa_name}（游戏可能还没加载完）。")


def adb_push_with_perms(local_path: str, remote_path: str) -> str:
    """推送文件到手机，自动对齐目标目录的 uid:gid 与 660 权限，并返回设备端 MD5 校验结果。"""
    remote_dir = os.path.dirname(remote_path).replace("\\", "/")
    run_adb(["shell", f"mkdir -p '{remote_dir}'"])
    # 读取目标目录的属主属组（Kuyo 为 u0_a626:ext_data_rw）
    owner_grp = run_adb(["shell", f"stat -c '%u:%g' '{remote_dir}'"]).strip()
    run_adb(["push", local_path, remote_path])
    if owner_grp and ":" in owner_grp:
        run_adb(["shell", f"chown {owner_grp} '{remote_path}' && chmod 660 '{remote_path}'"], check=False)
    remote_md5 = run_adb(["shell", f"md5sum '{remote_path}'"]).split()[0].strip()
    local_md5 = md5_file(local_path)
    if remote_md5 != local_md5:
        raise RuntimeError(f"MD5 校验失败: {remote_path} (local={local_md5}, remote={remote_md5})")
    return remote_md5


# =============================================================================
# 翻译记忆 (TM) 读写与补充译文导入
# =============================================================================

def load_tm(tm_path: str) -> dict:
    # 兼容自动回退：如果传入 .json 但只存在 .json.gz（或反之）则自动读取
    actual = tm_path
    if not os.path.isfile(actual):
        if actual.endswith(".json") and os.path.isfile(actual + ".gz"):
            actual = actual + ".gz"
        elif actual.endswith(".json.gz") and os.path.isfile(actual[:-3]):
            actual = actual[:-3]
    if os.path.isfile(actual):
        if actual.endswith(".gz"):
            with gzip.open(actual, "rt", encoding="utf-8") as f:
                data = json.load(f)
        else:
            with open(actual, "r", encoding="utf-8") as f:
                data = json.load(f)
        for k in ("ui_by_key", "ui_by_kr", "story_by_key", "story_by_kr"):
            data.setdefault(k, {})
        return data
    return {"meta": {}, "ui_by_key": {}, "ui_by_kr": {}, "story_by_key": {}, "story_by_kr": {}}


def save_tm(tm_path: str, tm: dict) -> None:
    os.makedirs(os.path.dirname(tm_path), exist_ok=True)
    tm["meta"] = {
        "updated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "ui_by_key": len(tm["ui_by_key"]),
        "ui_by_kr": len(tm["ui_by_kr"]),
        "story_by_key": len(tm["story_by_key"]),
        "story_by_kr": len(tm["story_by_kr"]),
    }
    if tm_path.endswith(".gz"):
        with gzip.open(tm_path, "wt", encoding="utf-8", compresslevel=6) as f:
            json.dump(tm, f, ensure_ascii=False)
    else:
        with open(tm_path, "w", encoding="utf-8") as f:
            json.dump(tm, f, ensure_ascii=False)


def load_tsv_overrides(tsv_paths: List[str]) -> Tuple[Dict[str, str], Dict[str, str], Dict[str, str]]:
    """
    加载补充翻译 TSV。支持两种格式:
      A) 3列/4列导出格式: key_or_hash \\t korean \\t chinese [\\t ...]
      B) 补全明细格式:     表(kr/scen) \\t 键 \\t 韩文原文 \\t 修正前 \\t 修正后
    返回: (by_key, by_hash_hex, by_kr)
    """
    by_key: Dict[str, str] = {}
    by_hash: Dict[str, str] = {}
    by_kr: Dict[str, str] = {}
    for p in tsv_paths:
        if not p or not os.path.isfile(p):
            continue
        with open(p, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
        for idx, line in enumerate(lines):
            if not line.strip():
                continue
            cols = line.split("\t")
            if idx == 0 and cols[0] in ("表", "key", "hash", "id", "键"):
                continue
            if len(cols) >= 5 and cols[0] in ("kr", "scen", "story"):
                key, kr, cn = cols[1].strip(), cols[2], cols[4]
            elif len(cols) >= 3:
                key, kr, cn = cols[0].strip(), cols[1], cols[2]
            else:
                continue
            if not cn or cn == kr:
                continue
            # 反转义字面量 \n -> 真实换行
            cn_val = cn.replace("\\n", "\n").replace("\\r", "\r")
            kr_val = kr.replace("\\n", "\n").replace("\\r", "\r")
            if re.fullmatch(r"0x[0-9a-fA-F]{16}", key):
                by_hash[key.lower()] = cn_val
            elif key:
                by_key[key] = cn_val
            if kr_val and KOR_RE.search(kr_val):
                by_kr[kr_val] = cn_val
    return by_key, by_hash, by_kr


# =============================================================================
# 核心子命令实现
# =============================================================================

def _q_export_count(libpa_path: str) -> int:
    from elftools.elf.elffile import ELFFile
    with open(libpa_path, "rb") as f:
        elf = ELFFile(f)
        ds = elf.get_section_by_name(".dynsym")
        return sum(1 for s in ds.iter_symbols()
                   if s["st_shndx"] != "SHN_UNDEF" and s.name and re.fullmatch(r"q[0-9a-f]{16}", s.name))


def _pull_libpa_candidates(env: dict) -> str:
    """从手机 lib/arm64 拉取所有小体积 .so（加密库只有几百 KB），返回识别出的 libpa 路径。"""
    os.makedirs(WORK_PULL_DIR, exist_ok=True)
    lib_pull_dir = os.path.join(WORK_PULL_DIR, "libs")
    os.makedirs(lib_pull_dir, exist_ok=True)
    for stale in os.listdir(lib_pull_dir):  # 清掉上次版本残留，避免误识别旧库
        if stale.endswith(".so"):
            os.remove(os.path.join(lib_pull_dir, stale))
    listing = run_adb(["shell", f"cd '{env['lib_dir']}' && for f in *.so; do [ -f \"$f\" ] && stat -c '%s %n' \"$f\"; done"], check=False)
    for line in listing.splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        size, fn = int(parts[0]), parts[1].strip()
        if fn in ("libil2cpp.so", "libunity.so", "libmain.so") or size > 8_000_000:
            continue
        if not re.match(r"lib[a-z]{1,4}[0-9a-f]{8,32}\.so$", fn):
            continue
        run_adb(["pull", f"{env['lib_dir']}/{fn}", os.path.join(lib_pull_dir, fn)])
    libpa = tc.find_libpa_in_dir(lib_pull_dir)
    if not libpa:
        raise RuntimeError("未能在手机 lib/arm64 目录自动识别到加密原生库 (libpa*.so)")
    return libpa


def _verify_key_with_phone_table(env: dict, mk: bytes) -> dict:
    """拉一个手机上的真实表文件，校验魔数并做一次解密回环。"""
    biggest = run_adb(["shell", f"ls -S '{env['packages_dir']}/table'/*.client 2>/dev/null | head -n 1"], check=False)
    if not biggest.strip():
        return {"verified": False, "reason": "手机 table 目录下没有 .client 文件"}
    tmp = os.path.join(WORK_PULL_DIR, "_verify_" + os.path.basename(biggest.strip()))
    run_adb(["pull", biggest.strip(), tmp])
    envu = UnityPy.load(tmp)
    for o in envu.objects:
        if o.type.name != "TextAsset":
            continue
        nm, s = tc.read_textasset_bytes(o)
        mode = tc.magic_mode_of(s, nm, mk)
        if mode is None:
            continue
        pt = tc.decrypt_v2(s, nm, mk)
        return {"verified": True, "file": os.path.basename(tmp), "asset": nm, "magic_mode": mode, "plaintext_bytes": len(pt)}
    return {"verified": False, "reason": f"{os.path.basename(tmp)} 里没有能匹配该密钥的 TextAsset"}


def cmd_extract_key(args) -> dict:
    il2cpp = getattr(args, "il2cpp", None)
    libpa = getattr(args, "libpa", None)
    live_rw_path = getattr(args, "live_rw", None)

    # ---- 方式 A：显式给出 libil2cpp.so + libpa*.so 且没有运行时数据 -> 旧版静态逆向 (1.6.91 ~ 1.6.1127)
    if il2cpp and libpa and not live_rw_path:
        print(f"[逆向] 正在分析 {os.path.basename(il2cpp)} + {os.path.basename(libpa)} (静态 v2) ...")
        info = tc.derive_master_key_v2(il2cpp, libpa)
        info["method"] = "v2-static-emu"
        info["magic_mode"] = tc.MAGIC_V2
        _save_key_cache(info)
        return info

    # ---- 方式 B：自动 (默认)。从手机拉 libpa，判断架构后选 v3(运行时数据+仿真) 或回退 v2
    env = None
    if not libpa:
        env = detect_phone_env(getattr(args, "serial", None))
        print(f"[ADB] 设备 {env['device']} ({env['mode']} 模式)，正在拉取原生库 ...")
        libpa = _pull_libpa_candidates(env)
    print(f"[逆向] 加密库: {os.path.basename(libpa)} (q 导出 {_q_export_count(libpa)} 个)")

    if _q_export_count(libpa) >= 6 and not live_rw_path:
        # 旧架构：6 槽位 vtable，走原来的静态链路
        if env is None:
            env = detect_phone_env(getattr(args, "serial", None))
        il2cpp = os.path.join(WORK_PULL_DIR, "libil2cpp.so")
        print(f"[ADB] 正在从手机拉取 libil2cpp.so ({env['lib_dir']}) ...")
        run_adb(["pull", f"{env['lib_dir']}/libil2cpp.so", il2cpp])
        print(f"[逆向] 正在分析 {os.path.basename(il2cpp)} + {os.path.basename(libpa)} ...")
        info = tc.derive_master_key_v2(il2cpp, libpa)
        info["method"] = "v2-static-emu"
        info["magic_mode"] = tc.MAGIC_V2
        _save_key_cache(info)
        return info

    # ---- 新架构 (10704+)：v3
    loc = tc.locate_key_provider_v3(libpa)
    print(f"[逆向] 已定位: 文本键哈希 0x{loc['hash_fn']:x} -> HMAC 封装 0x{loc['hmac_fn']:x} -> 取密钥函数 0x{loc['key_fn']:x}")

    if live_rw_path:
        from elftools.elf.elffile import ELFFile
        with open(libpa, "rb") as f:
            elf = ELFFile(f)
            seg = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD" and int(s["p_flags"]) & 2][-1]
        live_rw, rw_vaddr, pid = open(live_rw_path, "rb").read(), int(seg["p_vaddr"]), 0
        print(f"[运行时] 使用已保存的进程数据 {live_rw_path} ({len(live_rw)} 字节)")
    else:
        if env is None:
            env = detect_phone_env(getattr(args, "serial", None))
        env["_libpa_local"] = libpa
        pids = game_pids()
        print(f"[ADB] 游戏进程 {','.join(pids) or '未运行'}，正在只读读取 libpa 运行时数据段 ...")
        live_rw, rw_vaddr, pid = read_live_libpa_rw(env, os.path.basename(libpa))
        dump = os.path.join(WORK_PULL_DIR, "live_rw.bin")
        with open(dump, "wb") as f:
            f.write(live_rw)
        print(f"[运行时] 已读取 {len(live_rw):,} 字节 (pid {pid}, 段 vaddr 0x{rw_vaddr:x}) -> {dump}")

    info = tc.derive_master_key_v3(libpa, live_rw, rw_vaddr, loc["key_fn"])
    info.update({
        "method": "v3-live-emu",
        "magic_mode": tc.MAGIC_V3,
        "libpa_name": os.path.basename(libpa),
        "libpa_md5": md5_file(libpa),
        "hash_fn": f"0x{loc['hash_fn']:x}",
        "hmac_fn": f"0x{loc['hmac_fn']:x}",
        "key_fn": f"0x{loc['key_fn']:x}",
        "rw_vaddr": rw_vaddr,
        "pid": pid,
    })
    mk = bytes.fromhex(info["master_key"])
    text_key = __import__("hmac").new(mk, b"text-key", hashlib.sha256).digest()[:16].hex()
    info["text_key_k0k1"] = text_key

    if env is None and not live_rw_path:
        env = detect_phone_env(getattr(args, "serial", None))
    if env is not None:
        v = _verify_key_with_phone_table(env, mk)
        info["verify"] = v
        if not v.get("verified"):
            raise RuntimeError(f"密钥未能通过真实表文件校验: {v}")
        print(f"[校验] 用手机上的 {v['file']} / {v['asset']} 验证通过 (魔数 {v['magic_mode']}, 解出 {v['plaintext_bytes']:,} 字节)")

    _save_key_cache(info)
    print(f"  MASTER_KEY: {info['master_key']}")
    print(f"  魔数规则  : {info['magic_mode']}")
    print(f"  提取方式  : {info['method']}")
    print(f"  已缓存到  : {KEY_CACHE}")
    return info


def _save_key_cache(info: dict) -> None:
    os.makedirs(os.path.dirname(KEY_CACHE), exist_ok=True)
    with open(KEY_CACHE, "w", encoding="utf-8") as f:
        json.dump(info, f, indent=2, ensure_ascii=False)


def _resolve_mk(key_arg: Optional[str]) -> bytes:
    if key_arg:
        return bytes.fromhex(key_arg.strip())
    if os.path.isfile(KEY_CACHE):
        info = json.load(open(KEY_CACHE, "r", encoding="utf-8"))
        return bytes.fromhex(info["master_key"])
    raise RuntimeError("未提供 --key 且尚无缓存密钥，请先运行 extract-key 或 auto-update。")


def cmd_export_tm(args) -> None:
    mk = _resolve_mk(args.key)
    tm = load_tm(args.tm)

    # 1. 可选：从旧版 1.6.61 原版/汉化表或 20261011 补全表导入明文 UI 键 -> 中文（用于跨版本重算 TXT2 哈希！）
    if args.legacy_kr:
        print(f"[TM] 正在导入旧版明文键 UI 表: {args.legacy_kr}")
        env = UnityPy.load(args.legacy_kr)
        added = 0
        for o in env.objects:
            if o.type.name == "TextAsset":
                _, s = tc.read_textasset_bytes(o)
                pt = tc.decrypt_legacy(s)
                _, fmt, info = tc.parse_ui_plaintext(pt)
                if fmt == "MPDICT":
                    for k, v in info["dict"].items():
                        if not k.startswith("~pad") and v:
                            tm["ui_by_key"][k] = v
                            added += 1
                elif fmt == "TXT1":
                    for k, v in zip(info["keys"], info["values"]):
                        if v:
                            tm["ui_by_key"][k] = v
                            added += 1
        print(f"  导入旧版 UI 明文键译文: {added} 条")

    # 2. 新版 (v2) 原版 UI + 汉化 UI 对照 -> 导入 ui_by_kr，并尽量用已有明文键回填最新中文译文！
    if args.orig_ui and args.patch_ui:
        print(f"[TM] 正在对照提取 v2 UI 译文: {args.orig_ui} <-> {args.patch_ui}")
        def _load_txt2(path):
            env = UnityPy.load(path)
            for o in env.objects:
                if o.type.name == "TextAsset":
                    nm, s = tc.read_textasset_bytes(o)
                    pt = tc.decrypt_v2(s, nm, mk)
                    _, fmt, info = tc.parse_ui_plaintext(pt)
                    assert fmt == "TXT2"
                    return dict(zip(info["hashes"], info["values"]))
            raise RuntimeError(f"未在 {path} 找到 TextAsset")

        orig_map = _load_txt2(args.orig_ui)
        patch_map = _load_txt2(args.patch_ui)

        # 用已有 ui_by_key 算当前版本哈希 -> 反查 patch_map 最新译文以刷新 ui_by_key
        refreshed = 0
        for k in list(tm["ui_by_key"].keys()):
            h = tc.text_key_hash(k, mk)
            if h in patch_map and HAN_RE.search(patch_map[h]) and not KOR_RE.search(patch_map[h]):
                tm["ui_by_key"][k] = patch_map[h]
                refreshed += 1

        kr_added = 0
        for h, kr in orig_map.items():
            cn = patch_map.get(h)
            if cn is not None and cn != kr and not KOR_RE.search(cn):
                tm["ui_by_kr"][kr] = cn
                kr_added += 1
        print(f"  刷新明文键最新译文: {refreshed} 条 | 新增韩->中对照: {kr_added} 条")

    # 3. 新版 (v2) 剧情分页表对照 -> 导入 story_by_key + story_by_kr
    if args.patch_paged:
        print(f"[TM] 正在提取 v2 剧情分页译文: {args.patch_paged}")
        orig_story = {}
        if args.orig_paged:
            env_o = UnityPy.load(args.orig_paged)
            for o in env_o.objects:
                if o.type.name == "TextAsset":
                    nm, s = tc.read_textasset_bytes(o)
                    if "Index" in nm:
                        continue
                    pt = tc.decrypt_v2(s, nm, mk)
                    d = msgpack.unpackb(tc.decode_lz4_block_array(pt), raw=False)
                    if isinstance(d, dict):
                        orig_story.update(d)

        env_p = UnityPy.load(args.patch_paged)
        sk_added = skr_added = 0
        for o in env_p.objects:
            if o.type.name == "TextAsset":
                nm, s = tc.read_textasset_bytes(o)
                if "Index" in nm:
                    continue
                pt = tc.decrypt_v2(s, nm, mk)
                d = msgpack.unpackb(tc.decode_lz4_block_array(pt), raw=False)
                if isinstance(d, dict):
                    for k, cn in d.items():
                        if isinstance(cn, str) and cn and not KOR_RE.search(cn):
                            tm["story_by_key"][k] = cn
                            sk_added += 1
                            kr = orig_story.get(k)
                            if kr and kr != cn and KOR_RE.search(kr):
                                tm["story_by_kr"][kr] = cn
                                skr_added += 1
        print(f"  导入剧情键译文: {sk_added} 条 | 韩->中对照: {skr_added} 条")

    # 4. 可选：导入补充 TSV（如补全明细.tsv）
    if args.tsv:
        by_key, _, by_kr = load_tsv_overrides(args.tsv)
        for k, v in by_key.items():
            # 同时写入 ui_by_key 与 story_by_key（按存在或键名判断）
            if k in tm["story_by_key"] or "Ep" in k or "Scenario" in k or "Story" in k:
                tm["story_by_key"][k] = v
            else:
                tm["ui_by_key"][k] = v
        for kr, cn in by_kr.items():
            tm["ui_by_kr"].setdefault(kr, cn)
            tm["story_by_kr"].setdefault(kr, cn)
        print(f"  合并补充 TSV: 键={len(by_key)}, 原文={len(by_kr)}")

    save_tm(args.tm, tm)
    print(f"[完成] 翻译记忆库已保存至 {args.tm} -> {tm['meta']}")


def match_newline_style(orig: str, cn: str) -> str:
    """让译文的换行写法与原版同一行保持一致。

    原版表里有的行用字面量 `\\n`（反斜杠 + n 两个字符），有的行用真正的换行符；
    补充 TSV 里的 `\\n` 会被统一还原成真正的换行符，这里按原版的写法再换回去。
    """
    lit, real = "\\n" in orig, "\n" in orig
    if lit and not real:
        return cn.replace("\r\n", "\n").replace("\n", "\\n")
    if real and not lit:
        return cn.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\r", "\r")
    return cn


# 名字对照表：名字、地名、称谓一律用社区作者（如日然人）的译法。根目录那份是正本，工具目录里的是副本。
GLOSSARY_FILES = [
    os.path.join(os.path.dirname(TOOL_DIR), "名字对照表.tsv"),
    os.path.join(TOOL_DIR, "names", "名字对照表.tsv"),
]
_GLOSSARY = None


def load_glossary() -> list:
    """返回 [(韩文, 中文, 类别), ...]；没有对照表时返回空列表。"""
    global _GLOSSARY
    if _GLOSSARY is None:
        _GLOSSARY = []
        for p in GLOSSARY_FILES:
            if os.path.isfile(p):
                with open(p, "r", encoding="utf-8-sig") as f:
                    for line in f.read().split("\n")[1:]:
                        c = line.rstrip("\r").split("\t")
                        if len(c) >= 5 and c[0].strip() and c[1].strip():
                            _GLOSSARY.append((c[0].strip(), c[1].strip(), c[4].strip()))
                break
    return _GLOSSARY


def names_missing(kr: str, cn: str) -> list:
    """原句里出现的角色名/地名，译文里却没有用对照表里的写法 -> 返回这些名字（韩文, 中文）。"""
    out = []
    for name, std, cat in load_glossary():
        if cat not in ("角色", "地名/组织") or std in cn:
            continue
        m = re.search(r"(?<![가-힣])" + re.escape(name), kr)
        if not m:
            continue
        # 与普通词同形的名字：后面接的是动词词尾时不算人名（나타나다「出现」、오르다「上升」、마리「只/头」）
        tail = kr[m.end(): m.end() + 2]
        if (name == "나타" and tail and tail[0] in "내나났니") or (name == "오르" and tail.startswith("르")):
            continue
        out.append((name, std))
    return out


def rebuild_ui_bundle(
    orig_ui_path: str,
    out_ui_path: str,
    mk: bytes,
    tm: dict,
    extra_by_key: Dict[str, str],
    extra_by_hash: Dict[str, str],
    extra_by_kr: Dict[str, str],
    untrans_out: Optional[str] = None,
) -> dict:
    """从原版 UI bundle 无损重建汉化后的 UnityFS v8 (flags=0x243) 补丁。"""
    env = UnityPy.load(orig_ui_path)
    ta_obj = next((o for o in env.objects if o.type.name == "TextAsset"), None)
    if ta_obj is None:
        raise RuntimeError(f"未在 {orig_ui_path} 找到 TextAsset")

    d = ta_obj.read()
    nm = d.m_Name
    raw_s = d.m_Script.encode("utf-8", "surrogateescape") if isinstance(d.m_Script, str) else d.m_Script
    magic_mode = tc.magic_mode_of(raw_s, nm, mk)  # 跟随原版封装: v2 固定魔数 / v3 文件名魔数
    pt = tc.decrypt_v2(raw_s, nm, mk)
    prefix, fmt, info = tc.parse_ui_plaintext(pt)
    if fmt != "TXT2":
        raise RuntimeError(f"期望 TXT2 格式，实际为 {fmt}")

    # 预计算当前 MASTER_KEY 下的 明文键 -> 64位哈希 映射表！
    hash_to_cn: Dict[int, str] = {}
    hash_to_keyname: Dict[int, str] = {}
    for k, cn in tm["ui_by_key"].items():
        h = tc.text_key_hash(k, mk)
        hash_to_cn[h] = cn
        hash_to_keyname[h] = k
    for k, cn in extra_by_key.items():
        h = tc.text_key_hash(k, mk)
        hash_to_cn[h] = cn
        hash_to_keyname[h] = k
    for h_hex, cn in extra_by_hash.items():
        hash_to_cn[int(h_hex, 16)] = cn

    ui_by_kr = tm["ui_by_kr"]
    hashes = info["hashes"]
    orig_vals = info["values"]
    new_vals: List[str] = []
    untrans_rows: List[Tuple[str, str]] = []

    hit_key = hit_kr = unchanged_no_kr = miss_kr = 0
    name_dev = collections.Counter()
    for h, orig in zip(hashes, orig_vals):
        # 优先级：1) 补充译文(按哈希/键/原文)  2) 原文精确命中(1127最新高质译文)  3) 明文键重哈希命中
        h_key = f"0x{h:016x}"
        cn = None
        if h_key in extra_by_hash:
            cn = extra_by_hash[h_key]
            hit_key += 1
        elif orig in extra_by_kr:
            cn = extra_by_kr[orig]
            hit_kr += 1
        elif h in hash_to_cn and hash_to_keyname.get(h) in extra_by_key:
            cn = hash_to_cn[h]
            hit_key += 1
        elif orig in ui_by_kr:
            cn = ui_by_kr[orig]
            hit_kr += 1
        elif h in hash_to_cn:
            cn = hash_to_cn[h]
            hit_key += 1

        if cn is not None:
            val = match_newline_style(orig, cn)
            new_vals.append(val)
            for missing in names_missing(orig, val):
                name_dev[missing] += 1
        else:
            new_vals.append(orig)
            if KOR_RE.search(orig):
                miss_kr += 1
                label = hash_to_keyname.get(h, h_key)
                untrans_rows.append((label, orig))
            else:
                unchanged_no_kr += 1

    new_pt = tc.build_ui_plaintext_txt2(prefix, info["ver"], hashes, new_vals)
    new_ct = tc.encrypt_v2(new_pt, nm, mk, magic_mode)
    d.m_Script = new_ct.decode("utf-8", "surrogateescape")
    d.save()

    os.makedirs(os.path.dirname(out_ui_path), exist_ok=True)
    saved = env.file.save(packer="original")
    with open(out_ui_path, "wb") as f:
        f.write(saved)

    if untrans_out:
        os.makedirs(os.path.dirname(untrans_out), exist_ok=True)
        with open(untrans_out, "w", encoding="utf-8", newline="\n") as f:
            f.write("key_or_hash\tkorean\tchinese\n")
            for lbl, kr in untrans_rows:
                esc = kr.replace("\r", "\\r").replace("\n", "\\n").replace("\t", " ")
                f.write(f"{lbl}\t{esc}\t\n")

    return {
        "file": os.path.basename(out_ui_path),
        "total": len(hashes),
        "hit_kr": hit_kr,
        "hit_key": hit_key,
        "non_kr": unchanged_no_kr,
        "untranslated_kr": miss_kr,
        "name_deviations": sum(name_dev.values()),
        "name_dev_top": [f"{k[0]}→{k[1]}×{v}" for k, v in name_dev.most_common(6)],
        "size": len(saved),
    }


def rebuild_paged_bundle(
    orig_paged_path: str,
    out_paged_path: str,
    mk: bytes,
    tm: dict,
    extra_by_key: Dict[str, str],
    extra_by_kr: Dict[str, str],
    untrans_out: Optional[str] = None,
) -> dict:
    """从原版剧情分页 bundle 无损重建全部页面（严格保留 Index 页原样不动）。"""
    env = UnityPy.load(orig_paged_path)
    story_by_key = tm["story_by_key"]
    story_by_kr = tm["story_by_kr"]

    pages_total = pages_modified = 0
    name_dev = collections.Counter()
    rows_total = hit_key = hit_kr = non_kr = miss_kr = 0
    untrans_rows: List[Tuple[str, str]] = []

    for o in env.objects:
        if o.type.name != "TextAsset":
            continue
        d = o.read()
        nm = d.m_Name
        if "Index" in nm:
            continue
        pages_total += 1
        raw_s = d.m_Script.encode("utf-8", "surrogateescape") if isinstance(d.m_Script, str) else d.m_Script
        magic_mode = tc.magic_mode_of(raw_s, nm, mk)
        pt = tc.decrypt_v2(raw_s, nm, mk)
        page_dict = msgpack.unpackb(tc.decode_lz4_block_array(pt), raw=False)
        if not isinstance(page_dict, dict):
            continue

        changed = False
        new_dict = {}
        for k, orig in page_dict.items():
            rows_total += 1
            if not isinstance(orig, str):
                new_dict[k] = orig
                continue
            cn = None
            if k in extra_by_key:
                cn = extra_by_key[k]
                hit_key += 1
            elif orig in extra_by_kr:
                cn = extra_by_kr[orig]
                hit_kr += 1
            elif k in story_by_key:
                cn = story_by_key[k]
                hit_key += 1
            elif orig in story_by_kr:
                cn = story_by_kr[orig]
                hit_kr += 1

            if cn is not None:
                val = match_newline_style(orig, cn)
                new_dict[k] = val
                for missing in names_missing(orig, val):
                    name_dev[missing] += 1
                if cn != orig:
                    changed = True
            else:
                new_dict[k] = orig
                if KOR_RE.search(orig):
                    miss_kr += 1
                    untrans_rows.append((k, orig))
                else:
                    non_kr += 1

        if changed:
            pages_modified += 1
            inner = msgpack.packb(new_dict, use_bin_type=True)
            new_pt = tc.encode_lz4_block_array(inner, chunk_size=65536)
            new_ct = tc.encrypt_v2(new_pt, nm, mk, magic_mode)
            d.m_Script = new_ct.decode("utf-8", "surrogateescape")
            d.save()

    os.makedirs(os.path.dirname(out_paged_path), exist_ok=True)
    saved = env.file.save(packer="original")
    with open(out_paged_path, "wb") as f:
        f.write(saved)

    if untrans_out:
        os.makedirs(os.path.dirname(untrans_out), exist_ok=True)
        with open(untrans_out, "w", encoding="utf-8", newline="\n") as f:
            f.write("key\tkorean\tchinese\n")
            for k, kr in untrans_rows:
                esc = kr.replace("\r", "\\r").replace("\n", "\\n").replace("\t", " ")
                f.write(f"{k}\t{esc}\t\n")

    return {
        "file": os.path.basename(out_paged_path),
        "pages": pages_total,
        "pages_modified": pages_modified,
        "total": rows_total,
        "hit_key": hit_key,
        "hit_kr": hit_kr,
        "non_kr": non_kr,
        "untranslated_kr": miss_kr,
        "name_deviations": sum(name_dev.values()),
        "name_dev_top": [f"{k[0]}→{k[1]}×{v}" for k, v in name_dev.most_common(6)],
        "size": len(saved),
    }


def audit_packages(packages_dir: str, mk: bytes) -> dict:
    """对整个 Packages 目录做全面健康度体检。"""
    table_dir = os.path.join(packages_dir, "table")
    found = tc.auto_discover_tables(table_dir, mk)
    report = {"packages_dir": packages_dir, "ui": None, "paged": None, "ok": True}

    if found["ui_table"]:
        fp = found["ui_table"]
        hdr = tc.inspect_unityfs_header(open(fp, "rb").read())
        env = UnityPy.load(fp)
        ta = next(o for o in env.objects if o.type.name == "TextAsset")
        nm, s = tc.read_textasset_bytes(ta)
        pt = tc.decrypt_v2(s, nm, mk)
        _, fmt, info = tc.parse_ui_plaintext(pt)
        cn_c = sum(1 for v in info["values"] if HAN_RE.search(v))
        kr_c = sum(1 for v in info["values"] if KOR_RE.search(v))
        report["ui"] = {
            "path": os.path.relpath(fp, packages_dir),
            "size": os.path.getsize(fp),
            "unity_flags": hex(hdr["flags"]),
            "engine": hdr["vengine"],
            "format": fmt,
            "rows": info["count"],
            "has_cn": cn_c,
            "has_kr": kr_c,
        }
        if hdr["flags"] != 0x243:
            report["ok"] = False
    else:
        report["ok"] = False

    if found["paged_story"]:
        fp = found["paged_story"]
        hdr = tc.inspect_unityfs_header(open(fp, "rb").read())
        env = UnityPy.load(fp)
        dict_ok = idx_cnt = err = rows = cn_c = kr_c = 0
        for o in env.objects:
            if o.type.name != "TextAsset":
                continue
            nm, s = tc.read_textasset_bytes(o)
            if "Index" in nm:
                idx_cnt += 1
                continue
            try:
                pt = tc.decrypt_v2(s, nm, mk)
                d = msgpack.unpackb(tc.decode_lz4_block_array(pt), raw=False)
                if isinstance(d, dict):
                    dict_ok += 1
                    rows += len(d)
                    for v in d.values():
                        if isinstance(v, str):
                            if HAN_RE.search(v):
                                cn_c += 1
                            if KOR_RE.search(v):
                                kr_c += 1
                else:
                    err += 1
            except Exception:
                err += 1
        report["paged"] = {
            "path": os.path.relpath(fp, packages_dir),
            "size": os.path.getsize(fp),
            "unity_flags": hex(hdr["flags"]),
            "engine": hdr["vengine"],
            "dict_ok": dict_ok,
            "index_cnt": idx_cnt,
            "errors": err,
            "rows": rows,
            "has_cn": cn_c,
            "has_kr": kr_c,
        }
        if err > 0 or hdr["flags"] != 0x243:
            report["ok"] = False
    else:
        report["ok"] = False

    return report


def cmd_audit(args) -> None:
    mk = _resolve_mk(args.key)
    rep = audit_packages(args.packages, mk)
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    if not rep["ok"]:
        sys.exit(1)


def cmd_build(args) -> None:
    mk = _resolve_mk(args.key)
    tm = load_tm(args.tm)
    extra_key, extra_hash, extra_kr = load_tsv_overrides(args.extra or [])

    orig_table_dir = args.orig_table
    found = tc.auto_discover_tables(orig_table_dir, mk)
    if not found["ui_table"] or not found["paged_story"]:
        raise RuntimeError(f"未在 {orig_table_dir} 中同时定位到 UI 表与剧情分页表: {found}")

    out_pkg = os.path.join(args.out, "Packages")
    out_ui = os.path.join(out_pkg, "table", os.path.basename(found["ui_table"]))
    out_paged = os.path.join(out_pkg, "table", "paged", os.path.basename(found["paged_story"]))

    print(f"[1/4] 重建主 UI 表 ({os.path.basename(found['ui_table'])}) ...")
    st_ui = rebuild_ui_bundle(
        found["ui_table"], out_ui, mk, tm, extra_key, extra_hash, extra_kr,
        untrans_out=os.path.join(args.out, "untranslated_ui.tsv"),
    )
    print(f"      -> {st_ui}")

    print(f"[2/4] 重建剧情分页表 ({os.path.basename(found['paged_story'])}) ...")
    st_pg = rebuild_paged_bundle(
        found["paged_story"], out_paged, mk, tm, extra_key, extra_kr,
        untrans_out=os.path.join(args.out, "untranslated_story.tsv"),
    )
    print(f"      -> {st_pg}")

    # 可选复制中文字体目录
    fonts_src = args.fonts or os.path.join(TOOL_DIR, "fonts")
    if os.path.isdir(fonts_src):
        print(f"[3/4] 附带中文字体 ({fonts_src}) ...")
        out_fonts = os.path.join(out_pkg, "fonts")
        os.makedirs(out_fonts, exist_ok=True)
        for fn in os.listdir(fonts_src):
            src_f = os.path.join(fonts_src, fn)
            if os.path.isfile(src_f):
                shutil.copy2(src_f, os.path.join(out_fonts, fn))
    else:
        print("[3/4] 未指定字体目录，本次仅输出语言表。")

    print("[4/4] 执行 100% 解密回环自检 ...")
    rep = audit_packages(out_pkg, mk)
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    if not rep["ok"]:
        raise RuntimeError("自检失败！请检查输出日志，切勿推送到手机。")
    print(f"\n[成功] 新版汉化包已生成并通过全量自检：{out_pkg}")
    if st_ui["untranslated_kr"] or st_pg["untranslated_kr"]:
        print(f"[提示] 本版本尚有未翻新增文本（UI: {st_ui['untranslated_kr']} 行，剧情: {st_pg['untranslated_kr']} 行），")
        print(f"       已导出到 {args.out}\\untranslated_ui.tsv 与 untranslated_story.tsv，填入中文后重新 build 即可。")


def cmd_install(args) -> None:
    pkg_dir = args.packages
    if not os.path.isdir(pkg_dir):
        raise RuntimeError(f"补丁 Packages 目录不存在: {pkg_dir}")

    env = detect_phone_env(getattr(args, "serial", None))
    print(f"[ADB] 已连接设备 {env['device']} ({env['mode']} 模式) -> {env['packages_dir']}")
    ensure_game_not_running()

    # 收集待安装文件列表
    rel_files = []
    for root, _, fns in os.walk(pkg_dir):
        for fn in fns:
            fp = os.path.join(root, fn)
            rel = os.path.relpath(fp, pkg_dir).replace("\\", "/")
            rel_files.append((rel, fp))
    if not rel_files:
        raise RuntimeError(f"{pkg_dir} 下没有找到可安装的文件")

    # 1. 先自动备份手机上对应的现有文件
    if not args.no_backup:
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        bk_dir = os.path.join(BACKUPS_DIR, f"backup_{ts}")
        os.makedirs(bk_dir, exist_ok=True)
        print(f"[备份] 正在备份手机现有原文件到 {bk_dir} ...")
        for rel, _ in rel_files:
            remote = f"{env['packages_dir']}/{rel}"
            exists = run_adb(["shell", f"[ -f '{remote}' ] && echo YES || echo NO"])
            if exists == "YES":
                local_bk = os.path.join(bk_dir, "Packages", rel.replace("/", os.sep))
                os.makedirs(os.path.dirname(local_bk), exist_ok=True)
                run_adb(["pull", remote, local_bk])
                print(f"  已备份: {rel} (MD5={md5_file(local_bk)})")
        # 记录最新备份指针
        with open(os.path.join(BACKUPS_DIR, "LATEST.txt"), "w", encoding="utf-8") as f:
            f.write(bk_dir)

    # 2. 推送补丁并校验 MD5
    print(f"[安装] 开始推送 {len(rel_files)} 个文件并校验 MD5 ...")
    for rel, fp in rel_files:
        remote = f"{env['packages_dir']}/{rel}"
        rmd5 = adb_push_with_perms(fp, remote)
        print(f"  [OK] {rel} ({os.path.getsize(fp):,} B, MD5={rmd5})")

    print("\n[完成] 补丁已全部写入手机并校验通过！现在可以直接打开 Kuyo 启动游戏。")


def cmd_restore(args) -> None:
    bk_dir = args.backup
    if not bk_dir:
        latest_txt = os.path.join(BACKUPS_DIR, "LATEST.txt")
        if not os.path.isfile(latest_txt):
            raise RuntimeError("未找到历史备份记录，请用 --backup 指定备份目录。")
        bk_dir = open(latest_txt, "r", encoding="utf-8").read().strip()
    pkg_dir = os.path.join(bk_dir, "Packages") if os.path.isdir(os.path.join(bk_dir, "Packages")) else bk_dir
    ns = argparse.Namespace(packages=pkg_dir, no_backup=True, serial=getattr(args, "serial", None))
    print(f"[还原] 使用备份目录: {pkg_dir}")
    cmd_install(ns)


def cmd_auto_update(args) -> None:
    """游戏更新后全自动：拉取手机新版原生库 -> 逆向密钥 -> 拉取全部表 -> 自动找表 -> 重建 -> 自检 -> (可选)安装。

    v3 取密钥要求游戏正在运行(已进主界面)；安装前会自动结束游戏进程。
    """
    env = detect_phone_env(getattr(args, "serial", None))
    print(f"=== Trickcal 全自动更新流水线 | 设备: {env['device']} ({env['mode']}) ===")

    # Step 1: 拉取原生库并提取新密钥
    key_info = cmd_extract_key(argparse.Namespace(il2cpp=None, libpa=None, live_rw=None, serial=getattr(args, "serial", None)))

    # Step 2: 从手机拉取整个 table 目录（文件名每次更新都会换，不再按体积猜）
    pull_tbl = os.path.join(WORK_PULL_DIR, "orig_table")
    if os.path.exists(pull_tbl):
        shutil.rmtree(pull_tbl)
    os.makedirs(WORK_PULL_DIR, exist_ok=True)
    print(f"[ADB] 正在拉取 {env['packages_dir']}/table (约 60MB) ...")
    run_adb(["pull", f"{env['packages_dir']}/table", pull_tbl])

    # Step 3: 构建并全量自检
    out_dir = args.out or OUTPUT_DIR
    cmd_build(argparse.Namespace(
        key=key_info["master_key"],
        tm=args.tm,
        extra=args.extra,
        orig_table=pull_tbl,
        fonts=args.fonts,
        out=out_dir,
    ))

    # Step 4: 按需自动安装
    if args.install:
        cmd_install(argparse.Namespace(packages=os.path.join(out_dir, "Packages"), no_backup=False, serial=getattr(args, "serial", None)))


def main() -> None:
    p = argparse.ArgumentParser(description="Trickcal: Revive 韩服一键汉化更新工具")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_au = sub.add_parser("auto-update", help="连接手机一键完成：拉取新版->提取密钥->重建补丁->自检->(可选)安装")
    p_au.add_argument("--tm", default=TM_DEFAULT, help="翻译记忆库 JSON 路径")
    p_au.add_argument("--extra", nargs="*", default=[], help="可选补充翻译 TSV 路径")
    p_au.add_argument("--fonts", default=os.path.join(TOOL_DIR, "fonts"), help="中文字体目录")
    p_au.add_argument("--out", default=OUTPUT_DIR, help="输出目录")
    p_au.add_argument("--install", action="store_true", help="构建自检通过后直接推送安装到手机")
    p_au.add_argument("--serial", help="多台设备时指定 adb 序列号 (也可用环境变量 ANDROID_SERIAL)")
    p_au.set_defaults(func=cmd_auto_update)

    p_ek = sub.add_parser("extract-key", help="提取 MASTER_KEY (自动选 v3 运行时仿真 / 旧版 v2 静态逆向)")
    p_ek.add_argument("--il2cpp", help="本地 libil2cpp.so 路径（与 --libpa 同时给出时走旧版静态逆向）")
    p_ek.add_argument("--libpa", help="本地 libpa*.so 路径（不填则自动从手机拉取并识别）")
    p_ek.add_argument("--live-rw", help="已保存的进程运行时数据段 (work_pull/live_rw.bin)，配合 --libpa 离线复现")
    p_ek.add_argument("--serial", help="多台设备时指定 adb 序列号")
    p_ek.set_defaults(func=cmd_extract_key)

    p_tm = sub.add_parser("export-tm", help="从已有汉化包提取/合并翻译记忆库")
    p_tm.add_argument("--key", help="32字节十六进制 MASTER_KEY（不填读缓存）")
    p_tm.add_argument("--tm", default=TM_DEFAULT, help="输出/合并的翻译记忆库 JSON")
    p_tm.add_argument("--legacy-kr", help="旧版明文键 kr.client（用于跨版本重算 TXT2 哈希）")
    p_tm.add_argument("--orig-ui", help="新版原版 UI 表")
    p_tm.add_argument("--patch-ui", help="新版汉化 UI 表")
    p_tm.add_argument("--orig-paged", help="新版原版剧情分页表")
    p_tm.add_argument("--patch-paged", help="新版汉化剧情分页表")
    p_tm.add_argument("--tsv", nargs="*", default=[], help="补充翻译 TSV 文件")
    p_tm.set_defaults(func=cmd_export_tm)

    p_bd = sub.add_parser("build", help="离线重建汉化补丁并执行全量自检")
    p_bd.add_argument("--key", help="32字节十六进制 MASTER_KEY（不填读缓存）")
    p_bd.add_argument("--tm", default=TM_DEFAULT, help="翻译记忆库 JSON")
    p_bd.add_argument("--extra", nargs="*", default=[], help="补充翻译 TSV")
    p_bd.add_argument("--orig-table", required=True, help="原版 Packages/table 目录")
    p_bd.add_argument("--fonts", default=os.path.join(TOOL_DIR, "fonts"), help="中文字体目录")
    p_bd.add_argument("--out", default=OUTPUT_DIR, help="输出目录")
    p_bd.set_defaults(func=cmd_build)

    p_ad = sub.add_parser("audit", help="体检补丁 Packages 目录")
    p_ad.add_argument("--key", help="32字节十六进制 MASTER_KEY（不填读缓存）")
    p_ad.add_argument("--packages", required=True, help="待检 Packages 目录")
    p_ad.set_defaults(func=cmd_audit)

    p_in = sub.add_parser("install", help="自动备份手机原文件并安装补丁 Packages 目录")
    p_in.add_argument("--packages", required=True, help="待安装的 Packages 目录")
    p_in.add_argument("--no-backup", action="store_true", help="跳过备份")
    p_in.add_argument("--serial", help="多台设备时指定 adb 序列号")
    p_in.set_defaults(func=cmd_install)

    p_rs = sub.add_parser("restore", help="从备份一键还原手机原版文件")
    p_rs.add_argument("--backup", help="指定备份目录（默认读取最近一次备份）")
    p_rs.add_argument("--serial", help="多台设备时指定 adb 序列号")
    p_rs.set_defaults(func=cmd_restore)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
