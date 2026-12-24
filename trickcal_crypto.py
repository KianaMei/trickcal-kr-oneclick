#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
trickcal_crypto.py — Trickcal: Revive (韩服) 1.6.91+ 动态密钥提取、表加解密、TXT2/Paged 编解码与 UnityFS v8 打包核心模块
完全独立，不依赖任何外部工作目录。
"""

import hashlib
import hmac
import os
import re
import struct
from typing import Dict, List, Optional, Tuple

import capstone
import lz4.block
import msgpack
import numpy as np
import UnityPy
from Crypto.Cipher import AES
from Crypto.Hash import SHA1
from Crypto.Protocol.KDF import PBKDF2
from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_TPIDR_EL0,
    UC_ARM64_REG_W1,
    UC_ARM64_REG_W19,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X21,
    UC_ARM64_REG_X29,
)

# 旧版 (1.6.55 ~ 1.6.61) 固定 PBKDF2 派生参数
_LEGACY_DERIVED = PBKDF2(
    b"fjioe034<>A.3Y<#E>%)KGB",
    bytes.fromhex("161616011c0e4816"),
    dkLen=48,
    count=1000,
    hmac_hash_module=SHA1,
)
LEGACY_KEY = _LEGACY_DERIVED[:32]
LEGACY_IV = _LEGACY_DERIVED[32:48]


# =============================================================================
# 1. 动态逆向提取 1.6.91+ 主密钥 (libil2cpp.so + libpa*.so -> MASTER_KEY)
# =============================================================================

def read_elf_build_id(so_path: str) -> bytes:
    """从 ELF 的 .note.gnu.build-id 读取 20 字节 GNU Build-ID。"""
    with open(so_path, "rb") as f:
        elf = ELFFile(f)
        for sec in elf.iter_sections():
            if sec["sh_type"] == "SHT_NOTE":
                for note in sec.iter_notes():
                    if note["n_name"] == "GNU" and note["n_type"] == "NT_GNU_BUILD_ID":
                        desc = note["n_desc"]
                        return bytes.fromhex(desc) if isinstance(desc, str) else bytes(desc)
    raise RuntimeError(f"未在 {so_path} 中找到 NT_GNU_BUILD_ID")


def find_libpa_in_dir(lib_dir: str) -> Optional[str]:
    """在 arm64 lib 目录中自动定位原生加密库（导出 q[16hex] 且含 ARMv8 AES 指令）。"""
    for fn in sorted(os.listdir(lib_dir)):
        if not fn.endswith(".so"):
            continue
        if fn in ("libil2cpp.so", "libunity.so", "libmain.so") or fn.startswith(("libFirebase", "libc++", "libcrashlytics")):
            continue
        fp = os.path.join(lib_dir, fn)
        try:
            with open(fp, "rb") as f:
                elf = ELFFile(f)
                dynsym = elf.get_section_by_name(".dynsym")
                if not dynsym:
                    continue
                q_exps = [
                    s.name for s in dynsym.iter_symbols()
                    if s["st_shndx"] != "SHN_UNDEF" and s.name and re.fullmatch(r"q[0-9a-f]{16}", s.name)
                ]
                # 1.6.91 有 >=6 个 q[16hex] 导出(6 槽位)；10704 起只剩 1 个(返回置换后的函数表)
                if not q_exps:
                    continue
                sec_t = elf.get_section_by_name(".text")
                if not sec_t:
                    continue
                arr = np.frombuffer(sec_t.data(), dtype="<u4")
                # 检测 ARMv8 硬件 AES 指令 (AESD/AESIMC)
                has_aes = np.any((arr & 0xFFFFFC00) == 0x4E285800)
                if has_aes:
                    return fp
        except Exception:
            continue
    return None


def _va_to_off(elf: ELFFile, va: int) -> Optional[int]:
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va < seg["p_vaddr"] + seg["p_filesz"]:
            return seg["p_offset"] + (va - seg["p_vaddr"])
    return None


def _decode_adr_adrp_add(insns: List[capstone.CsInsn], idx: int) -> Optional[int]:
    """解析 ARM64 的 `adr xd, #imm` 或 `adrp xd, #page; add xd, xd, #off` 目标地址。"""
    ins = insns[idx]
    if ins.mnemonic == "adr":
        m = re.search(r"#0x([0-9a-fA-F]+)", ins.op_str)
        return int(m.group(1), 16) if m else None
    if ins.mnemonic == "adrp":
        m = re.match(r"(x\d+),\s*#0x([0-9a-fA-F]+)", ins.op_str)
        if not m:
            return None
        reg, page = m.group(1), int(m.group(2), 16)
        for j in range(idx + 1, min(len(insns), idx + 6)):
            ins2 = insns[j]
            if ins2.mnemonic == "add":
                m2 = re.match(rf"x\d+,\s*{reg},\s*#0x([0-9a-fA-F]+)", ins2.op_str)
                if m2:
                    return page + int(m2.group(1), 16)
            elif ins2.mnemonic == "ldr":
                m2 = re.match(rf"[xwqd]\d+,\s*\[{reg},\s*#0x([0-9a-fA-F]+)\]", ins2.op_str)
                if m2:
                    return page + int(m2.group(1), 16)
        return page
    return None


def analyze_libpa(pa_path: str) -> dict:
    """
    自动分析 libpa*.so，提取：
      - vtable_export_name: 6槽位导出函数名（供在 libil2cpp.so 中找调用方）
      - const16: 16 字节固定常量（Build-ID 摘要前缀）
      - sm_start / sm_end: derive_master_key 状态机入口/出口地址
      - check_str / iv_prefix / text_key_str: 解混淆后的 HMAC 标签（默认 check / iv: / text-key）
    """
    pa_bytes = open(pa_path, "rb").read()
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)

    with open(pa_path, "rb") as f:
        elf = ELFFile(f)
        sec_t = elf.get_section_by_name(".text")
        td = sec_t.data()
        tb = sec_t["sh_addr"]
        dynsym = elf.get_section_by_name(".dynsym")
        exps = [
            (s.name, s["st_value"], s["st_size"])
            for s in dynsym.iter_symbols()
            if s["st_shndx"] != "SHN_UNDEF" and s.name and re.fullmatch(r"q[0-9a-f]{16}", s.name)
        ]

        # 1. 找 6 槽位 vtable 导出函数（特征：size 约 80~260B，含 cmp w1, #3 / #5，mov w8/w0, #6）
        vtable_exp = None
        vtable_targets = []
        for nm, va, sz in exps:
            if not (60 <= sz <= 320):
                continue
            off = _va_to_off(elf, va)
            insns = list(md.disasm(pa_bytes[off:off + sz], va))
            ops = [f"{i.mnemonic} {i.op_str}" for i in insns]
            text_join = "\n".join(ops)
            if "cmp w1, #3" in text_join and "cmp w1, #5" in text_join and ("#6" in text_join):
                # 提取写入 [x0] 的首个跳板目标（即 decrypt 包装）
                ptrs = []
                for idx, ins in enumerate(insns):
                    if ins.mnemonic in ("adrp", "adr"):
                        tgt = _decode_adr_adrp_add(insns, idx)
                        if tgt and tb <= tgt < tb + len(td):
                            ptrs.append(tgt)
                if len(ptrs) >= 5:
                    vtable_exp = (nm, va, ptrs)
                    break

        if not vtable_exp:
            raise RuntimeError(f"未在 {pa_path} 中定位到 6 槽位 vtable 导出函数")

        vtable_name, vtable_va, vtable_ptrs = vtable_exp

        # 2. 跟踪跳板 [0] -> decrypt_fn (0x39ba4)
        tramp0 = vtable_ptrs[0]
        off0 = _va_to_off(elf, tramp0)
        decrypt_va = None
        for ins in md.disasm(pa_bytes[off0:off0 + 32], tramp0):
            if ins.mnemonic == "b":
                decrypt_va = int(ins.op_str.lstrip("#"), 16)
                break
        if decrypt_va is None:
            decrypt_va = tramp0

        # 3. 在 decrypt_fn 头部找首个 bl -> derive_master_key (0x3a0cc)
        off_dec = _va_to_off(elf, decrypt_va)
        dec_insns = list(md.disasm(pa_bytes[off_dec:off_dec + 0x120], decrypt_va))
        derive_va = None
        for ins in dec_insns:
            if ins.mnemonic == "bl":
                derive_va = int(ins.op_str.lstrip("#"), 16)
                break
        if derive_va is None:
            raise RuntimeError("未在 decrypt 函数中找到 derive_master_key 调用")

        # 4. 在 derive_master_key 内找:
        #    - 第一个 bl -> get_build_digest (0x3a71c)
        #    - 状态机入口 (tbz w0, #0 后的下一条指令) 与出口 (cmp w0, w23; b.eq <sm_end>)
        off_drv = _va_to_off(elf, derive_va)
        drv_insns = list(md.disasm(pa_bytes[off_drv:off_drv + 0x160], derive_va))
        digest_fn_va = None
        sm_start = None
        sm_end = None
        for idx, ins in enumerate(drv_insns):
            if digest_fn_va is None and ins.mnemonic == "bl":
                digest_fn_va = int(ins.op_str.lstrip("#"), 16)
            elif digest_fn_va is not None and sm_start is None and ins.mnemonic == "tbz" and ins.op_str.startswith("w0, #0"):
                sm_start = drv_insns[idx + 1].address
            elif sm_start is not None and ins.mnemonic == "b.eq":
                # 状态机主循环退出跳转 (目标在当前指令之后且随后立即清零 sp)
                cand_end = int(ins.op_str.lstrip("#"), 16)
                if cand_end > ins.address:
                    sm_end = cand_end
                    break

        if not (digest_fn_va and sm_start and sm_end):
            raise RuntimeError(f"解析 derive_master_key 失败: digest={digest_fn_va}, sm={sm_start}..{sm_end}")

        # 5. 在 get_build_digest 内找 16 字节固定常量 const16 (adrp+add 后接 ldr q*, [x*])
        off_dig = _va_to_off(elf, digest_fn_va)
        dig_insns = list(md.disasm(pa_bytes[off_dig:off_dig + 0x100], digest_fn_va))
        const16 = None
        for idx, ins in enumerate(dig_insns):
            if ins.mnemonic == "adrp":
                addr = _decode_adr_adrp_add(dig_insns, idx)
                if addr and idx + 2 < len(dig_insns):
                    nxt = " ".join(f"{dig_insns[k].mnemonic} {dig_insns[k].op_str}" for k in range(idx + 1, min(len(dig_insns), idx + 4)))
                    if "ldr q" in nxt:
                        co = _va_to_off(elf, addr)
                        if co is not None:
                            const16 = pa_bytes[co:co + 16]
                            break
        if const16 is None:
            raise RuntimeError("未在 get_build_digest 中找到 16 字节常量")

        return {
            "vtable_export": vtable_name,
            "vtable_va": vtable_va,
            "decrypt_va": decrypt_va,
            "derive_va": derive_va,
            "digest_fn_va": digest_fn_va,
            "sm_start": sm_start,
            "sm_end": sm_end,
            "const16": const16,
            "check_str": b"check",
            "iv_prefix": b"iv:",
            "text_key_str": b"text-key",
        }


def extract_seed32_from_il2cpp(il2cpp_path: str, vtable_export_name: str) -> bytes:
    """
    在 libil2cpp.so 中自动追踪 vtable_export_name -> P/Invoke 封装 -> 调用方 -> 32字节种子构造函数，
    并用 Unicorn ARM64 仿真直接跑出精确的 32 字节运行时种子 seed32。
    """
    so_bytes = open(il2cpp_path, "rb").read()
    str_off = so_bytes.find(vtable_export_name.encode("ascii") + b"\x00")
    if str_off < 0:
        raise RuntimeError(f"在 {il2cpp_path} 中未找到导出名 {vtable_export_name}")

    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)

    with open(il2cpp_path, "rb") as f:
        elf = ELFFile(f)
        # 计算字符串 VA
        str_va = None
        for s in elf.iter_sections():
            if s["sh_offset"] <= str_off < s["sh_offset"] + s["sh_size"] and s["sh_addr"]:
                str_va = s["sh_addr"] + (str_off - s["sh_offset"])
                break
        if str_va is None:
            raise RuntimeError("无法将字符串偏移映射到 VA")

        sec_il = elf.get_section_by_name("il2cpp")
        i_va, i_off, i_sz = sec_il["sh_addr"], sec_il["sh_offset"], sec_il["sh_size"]
        i_arr = np.frombuffer(so_bytes[i_off:i_off + i_sz], dtype="<u4")

        # 1. 向量化定位 ADRP+ADD 引用 str_va -> P/Invoke 封装
        tpage = str_va & ~0xFFF
        toff = str_va & 0xFFF
        adrp_idx = np.where((i_arr & 0x9F000000) == 0x90000000)[0]
        w_adrp = i_arr[adrp_idx].astype(np.int64)
        immlo = (w_adrp >> 29) & 3
        immhi = (w_adrp >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        imm = np.where(imm >= (1 << 20), imm - (1 << 21), imm)
        pcs = i_va + adrp_idx.astype(np.int64) * 4
        pages = (pcs & ~0xFFF) + (imm << 12)
        cand_idx = adrp_idx[pages == tpage]

        wrapper_pc = None
        for idx in cand_idx:
            rd = int(i_arr[idx]) & 31
            for j in range(1, 8):
                if idx + j >= len(i_arr):
                    break
                w2 = int(i_arr[idx + j])
                if (w2 & 0xFFC00000) == 0x91000000 and ((w2 >> 5) & 31) == rd and ((w2 >> 10) & 0xFFF) == toff:
                    wrapper_pc = i_va + int(idx) * 4
                    break
            if wrapper_pc:
                break
        if not wrapper_pc:
            raise RuntimeError(f"未找到对 {vtable_export_name} (0x{str_va:x}) 的 ADRP+ADD 引用")

        # 回溯找到 P/Invoke 封装函数入口（前一个 ret 的下一条）
        fstart = wrapper_pc
        w_idx = (wrapper_pc - i_va) // 4
        for k in range(1, 48):
            if int(i_arr[w_idx - k]) == 0xD65F03C0:  # ret
                fstart = wrapper_pc - (k - 1) * 4
                break

        # 2. 向量化查找调用该 P/Invoke 封装的 BL 指令
        bl_idx = np.where((i_arr & 0xFC000000) == 0x94000000)[0]
        imm26 = (i_arr[bl_idx] & 0x03FFFFFF).astype(np.int64)
        imm26 = np.where(imm26 >= (1 << 25), imm26 - (1 << 26), imm26)
        bl_pcs = i_va + bl_idx.astype(np.int64) * 4
        bl_tgts = bl_pcs + (imm26 << 2)
        callers = bl_pcs[(bl_tgts >= fstart - 4) & (bl_tgts <= fstart + 4)]
        if len(callers) == 0:
            raise RuntimeError(f"未找到对 P/Invoke 封装 0x{fstart:x} 的调用方")
        caller_pc = int(callers[0])

        # 3. 在调用方紧随 `cmp w0, #5` 之后找到无参 BL -> seed32 构造函数
        c_off = i_off + (caller_pc - i_va)
        seed_fn_va = None
        saw_cmp5 = False
        for ins in md.disasm(so_bytes[c_off:c_off + 0x80], caller_pc):
            if ins.mnemonic == "cmp" and "#5" in ins.op_str:
                saw_cmp5 = True
            elif saw_cmp5 and ins.mnemonic == "bl":
                seed_fn_va = int(ins.op_str.lstrip("#"), 16)
                break
        if not seed_fn_va:
            raise RuntimeError(f"未在 0x{caller_pc:x} 附近定位到 seed32 构造函数")

        # 4. 扫描 seed_fn 头部：找出引用的全局页、array_new 与 init_metadata 桩函数地址、函数结束范围
        s_off = i_off + (seed_fn_va - i_va)
        head_insns = list(md.disasm(so_bytes[s_off:s_off + 0x100], seed_fn_va))
        global_pages = set()
        class_ptr_addrs = []
        array_new_va = None
        init_meta_va = None
        prev_w1_40 = False
        for idx, ins in enumerate(head_insns):
            if ins.mnemonic == "adrp":
                m = re.match(r"x\d+,\s*#0x([0-9a-fA-F]+)", ins.op_str)
                if m:
                    global_pages.add(int(m.group(1), 16))
                addr = _decode_adr_adrp_add(head_insns, idx)
                if addr and addr >= 0x8000000:
                    class_ptr_addrs.append(addr)
            elif ins.mnemonic == "mov" and "#0x40" in ins.op_str:
                prev_w1_40 = True
            elif ins.mnemonic == "bl":
                tgt = int(ins.op_str.lstrip("#"), 16)
                if prev_w1_40 and array_new_va is None:
                    array_new_va = tgt
                elif init_meta_va is None and array_new_va is None:
                    init_meta_va = tgt

        if array_new_va is None:
            raise RuntimeError(f"未在 seed_fn (0x{seed_fn_va:x}) 头部识别到 il2cpp_array_new")

        # 5. 使用 Unicorn 仿真 seed_fn (映射 64KB 代码窗口)
        code_base = seed_fn_va & ~0xFFF
        code_size = 0x10000
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))

        mu.mem_map(code_base, code_size)
        c_file_off = _va_to_off(elf, code_base)
        mu.mem_write(code_base, so_bytes[c_file_off:c_file_off + code_size])

        mapped_pages = {code_base + p for p in range(0, code_size, 0x1000)}
        def ensure_map(addr, sz=0x10000):
            base = addr & ~0xFFF
            for p in range(base, base + sz, 0x1000):
                if p not in mapped_pages:
                    mu.mem_map(p, 0x1000)
                    mapped_pages.add(p)

        # 映射桩页、堆、栈与全局页
        stub_addrs = [a for a in (array_new_va, init_meta_va) if a]
        for sa in stub_addrs:
            ensure_map(sa, 0x2000)
            mu.mem_write(sa, struct.pack("<I", 0xD65F03C0))  # RET

        LR_DONE = 0x10000000
        ensure_map(LR_DONE, 0x2000)
        mu.mem_write(LR_DONE, struct.pack("<I", 0xD65F03C0))

        HEAP_BASE = 0x20000000
        STACK_BASE = 0x30000000
        ensure_map(HEAP_BASE, 0x20000)
        ensure_map(STACK_BASE, 0x20000)

        for gp in global_pages:
            ensure_map(gp, 0x2000)
        # 给 Il2CppClass** 指针填上有效哑地址
        dummy_klass = HEAP_BASE + 0x1F000
        mu.mem_write(dummy_klass, struct.pack("<Q", dummy_klass + 0x100))
        for cp in class_ptr_addrs:
            ensure_map(cp, 0x1000)
            mu.mem_write(cp, struct.pack("<Q", dummy_klass))

        heap_cur = [HEAP_BASE]
        def hook_stubs(uc, addr, size, user_data):
            if addr == array_new_va:
                arr_len = uc.reg_read(UC_ARM64_REG_W1)
                ptr = heap_cur[0]
                heap_cur[0] += (0x20 + arr_len + 0x1F) & ~0x1F
                uc.mem_write(ptr + 0x18, struct.pack("<I", arr_len))
                uc.reg_write(UC_ARM64_REG_X0, ptr)

        for sa in stub_addrs:
            mu.hook_add(UC_HOOK_CODE, hook_stubs, begin=sa, end=sa + 4)

        mu.reg_write(UC_ARM64_REG_SP, STACK_BASE + 0x10000)
        mu.reg_write(UC_ARM64_REG_LR, LR_DONE)
        mu.reg_write(UC_ARM64_REG_X0, 0)

        mu.emu_start(seed_fn_va, LR_DONE, count=1_000_000)
        res_ptr = mu.reg_read(UC_ARM64_REG_X0)
        res_len = struct.unpack("<I", mu.mem_read(res_ptr + 0x18, 4))[0]
        seed32 = bytes(mu.mem_read(res_ptr + 0x20, res_len))
        if len(seed32) != 32:
            raise RuntimeError(f"提取到的 seed 长度异常: {len(seed32)}")
        return seed32


def derive_master_key_v2(il2cpp_path: str, pa_path: str) -> dict:
    """端到端动态提取 1.6.91+ MASTER_KEY（返回密钥与元数据字典）。"""
    pa_info = analyze_libpa(pa_path)
    build_id = read_elf_build_id(il2cpp_path)
    seed32 = extract_seed32_from_il2cpp(il2cpp_path, pa_info["vtable_export"])
    digest = hashlib.sha256(pa_info["const16"] + build_id + seed32).digest()

    # 用 Unicorn 仿真 libpa 的状态机 sm_start -> sm_end
    pa_bytes = open(pa_path, "rb").read()
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    with open(pa_path, "rb") as f:
        elf = ELFFile(f)
        max_va = 0
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                end = (seg["p_vaddr"] + seg["p_memsz"] + 0xFFF) & ~0xFFF
                max_va = max(max_va, end)
        mu.mem_map(0, max_va + 0x10000)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                mu.mem_write(seg["p_vaddr"], pa_bytes[seg["p_offset"]:seg["p_offset"] + seg["p_filesz"]])

    STACK = 0x40010000
    OUT_MK = 0x40018000
    TLS = 0x50000000
    mu.mem_map(0x40000000, 0x20000)
    mu.mem_map(TLS, 0x10000)
    mu.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS)
    mu.reg_write(UC_ARM64_REG_SP, STACK)
    mu.mem_write(STACK, digest)
    mu.reg_write(UC_ARM64_REG_X20, OUT_MK)
    mu.reg_write(UC_ARM64_REG_X0, 1)
    mu.reg_write(UC_ARM64_REG_W19, 1)
    mu.reg_write(UC_ARM64_REG_X21, TLS)
    mu.reg_write(UC_ARM64_REG_X29, STACK + 0xC0)
    mu.mem_write(STACK + 0xB8, struct.pack("<Q", 0))

    mu.emu_start(pa_info["sm_start"], pa_info["sm_end"], count=2_000_000)
    mk = bytes(mu.mem_read(OUT_MK, 32))
    magic4 = hmac.new(mk, pa_info["check_str"], hashlib.sha256).digest()[:4]

    return {
        "master_key": mk.hex(),
        "magic4": magic4.hex(),
        "build_id": build_id.hex(),
        "seed32": seed32.hex(),
        "const16": pa_info["const16"].hex(),
        "libpa_name": os.path.basename(pa_path),
        "vtable_export": pa_info["vtable_export"],
    }


# =============================================================================
# 1b. 10704+ (2026-12-10) 动态密钥提取 v3：运行时种子 + Unicorn 仿真密钥状态机
#
# 10704 版 libpa*.so 再次改架构：
#   - 导出只剩 1 个 q[16hex]（返回 33 槽位置换函数表）+ JNI_OnLoad，旧版 6 槽位特征失效；
#   - 32 字节种子不再一次传入，而是由 il2cpp 分 4 段(各 8 字节)经不同槽位喂入 libpa 的 .bss；
#   - 摘要 = 定制哈希(phdr 片段 + 种子 + 另两段 32 字节素材)，缓存于 libpa .bss；
#   - MASTER_KEY 由 16 个处理函数组成的状态机(初态/终态常量 + 选择表)从摘要派生，每次解密现算。
# 所以 v3 不再去静态追 il2cpp 的 4 段种子，而是：游戏运行时用 root 从进程读出 libpa 的
# .data+.bss(只读)，把整段运行时数据装进 Unicorn，直接调用 libpa 自己的“取密钥”函数。
# 函数地址不写死：SplitMix64 常量 0x94D049BB133111EB -> 文本键哈希函数 -> 其懒加载初始化
# 调用(HMAC 封装, 含 ipad 0x36/opad 0x5c) -> 封装内首个 bl 即取密钥函数。
# =============================================================================

SM_C3 = 0x94D049BB133111EB  # SplitMix64 第 3 常量，算法固定，用来定位 text-key 哈希函数


def eh_frame_functions(elf: ELFFile) -> List[Tuple[int, int]]:
    """从 .eh_frame_hdr 二分表读出全部函数 (start, size)。"""
    hdr = elf.get_section_by_name(".eh_frame_hdr")
    if hdr is None:
        raise RuntimeError("无 .eh_frame_hdr")
    raw = hdr.data()
    base = int(hdr["sh_addr"])
    p = 4

    def rd(enc: int) -> int:
        nonlocal p
        fmt, app = enc & 0x0F, enc & 0x70
        if fmt in (0x03, 0x0B):
            v = struct.unpack_from("<i" if fmt == 0x0B else "<I", raw, p)[0]
            p += 4
        elif fmt == 0x02:
            v = struct.unpack_from("<H", raw, p)[0]
            p += 2
        elif fmt == 0x0A:
            v = struct.unpack_from("<h", raw, p)[0]
            p += 2
        else:
            raise RuntimeError(f"不支持的 eh_frame_hdr 编码 {enc:#x}")
        return v + (base if app == 0x30 else 0)

    rd(raw[1])
    cnt = rd(raw[2])
    tab = sorted((rd(raw[3]), rd(raw[3])) for _ in range(cnt))
    return [(tab[i][0], (tab[i + 1][0] if i + 1 < cnt else tab[i][0] + 0x1000) - tab[i][0]) for i in range(cnt)]


def function_of(funcs: List[Tuple[int, int]], va: int) -> Optional[Tuple[int, int]]:
    import bisect
    starts = [f[0] for f in funcs]
    i = bisect.bisect_right(starts, va) - 1
    if i >= 0 and funcs[i][0] <= va < funcs[i][0] + funcs[i][1]:
        return funcs[i]
    return None


def _find_imm_builder(so_bytes: bytes, elf: ELFFile, value: int) -> List[int]:
    """在 .text 中查找 movz+movk 序列拼出 64 位立即数的指令地址。"""
    text = elf.get_section_by_name(".text")
    tb, to, ts = int(text["sh_addr"]), int(text["sh_offset"]), int(text["sh_size"])
    arr = np.frombuffer(so_bytes[to:to + ts], dtype="<u4").astype(np.int64)
    pcs = tb + np.arange(len(arr), dtype=np.int64) * 4
    halves = [(value >> (16 * k)) & 0xFFFF for k in range(4)]
    idx = np.where((arr & 0x7F800000) == 0x52800000)[0]
    w = arr[idx]
    out = []
    for k in np.where(((w >> 5) & 0xFFFF) == halves[0])[0]:
        i = idx[k]
        rd = w[k] & 31
        ok = True
        for h in range(1, 4):
            if halves[h] == 0:
                continue
            if i + h >= len(arr):
                ok = False
                break
            w2 = arr[i + h]
            if not ((w2 & 0x7F800000) == 0x72800000 and ((w2 >> 5) & 0xFFFF) == halves[h]
                    and ((w2 >> 21) & 3) == h and (w2 & 31) == rd):
                ok = False
                break
        if ok:
            out.append(int(pcs[i]))
    return out


def _bl_targets(pa_bytes: bytes, elf: ELFFile, start: int, size: int) -> List[Tuple[int, int]]:
    """列出函数内全部 bl (pc, target)。"""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    off = _va_to_off(elf, start)
    out = []
    for ins in md.disasm(pa_bytes[off:off + size], start):
        if ins.mnemonic == "bl":
            out.append((ins.address, int(ins.op_str.lstrip("#"), 16)))
    return out


def _has_hmac_pads(pa_bytes: bytes, elf: ELFFile, start: int, size: int) -> bool:
    """函数内同时出现 mov wN,#0x36 与 mov wN,#0x5c (HMAC ipad/opad)。"""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    off = _va_to_off(elf, start)
    ops = [f"{i.mnemonic} {i.op_str}" for i in md.disasm(pa_bytes[off:off + size], start)]
    return any(o.endswith("#0x36") for o in ops if o.startswith("mov ")) and any(o.endswith("#0x5c") for o in ops if o.startswith("mov "))


def _uses_hmac_pads(pa_bytes: bytes, elf: ELFFile, funcs: List[Tuple[int, int]], start: int, size: int) -> bool:
    """函数本身或直接调用的子函数内出现 HMAC ipad(0x36)/opad(0x5c)。"""
    if _has_hmac_pads(pa_bytes, elf, start, size):
        return True
    for _, sub_tgt in _bl_targets(pa_bytes, elf, start, size):
        sf = function_of(funcs, sub_tgt)
        if sf and _has_hmac_pads(pa_bytes, elf, sf[0], sf[1]):
            return True
    return False


def locate_key_provider_v3(pa_path: str) -> dict:
    """结构化定位 10704+ libpa 的取密钥函数 (等价旧版 derive_master_key 状态机入口)。"""
    pa_bytes = open(pa_path, "rb").read()
    with open(pa_path, "rb") as f:
        elf = ELFFile(f)
        funcs = eh_frame_functions(elf)
        cands = []
        for pc in _find_imm_builder(pa_bytes, elf, SM_C3):
            f = function_of(funcs, pc)
            if f:
                cands.append(f)
        last_err = None
        for hf in cands:
            # 哈希函数 -> 懒加载初始化调用(HMAC 封装) -> 封装内首个 bl = 取密钥函数
            for _, tgt in _bl_targets(pa_bytes, elf, hf[0], hf[1]):
                wf = function_of(funcs, tgt)
                if not wf or not _uses_hmac_pads(pa_bytes, elf, funcs, wf[0], wf[1]):
                    continue
                bls = _bl_targets(pa_bytes, elf, wf[0], wf[1])
                if not bls:
                    continue
                kf = function_of(funcs, bls[0][1])
                if not kf:
                    continue
                return {
                    "hash_fn": hf[0],
                    "hmac_fn": wf[0],
                    "key_fn": kf[0],
                    "key_fn_size": kf[1],
                }
            last_err = f"hash fn 0x{hf[0]:x} 内未找到 HMAC 封装/取密钥函数"
        raise RuntimeError(f"未能在 {pa_path} 中定位取密钥函数: {last_err or '无 SplitMix64 常量引用'}")


def derive_master_key_v3(pa_path: str, live_rw: bytes, rw_vaddr: int, key_fn: int) -> dict:
    """把 libpa 映射进 Unicorn，装入进程里读出的运行时 .data+.bss，调用取密钥函数得到 MASTER_KEY。"""
    pa_bytes = open(pa_path, "rb").read()
    with open(pa_path, "rb") as f:
        elf = ELFFile(f)
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))

        segs = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        max_va = max((int(s["p_vaddr"]) + int(s["p_memsz"]) + 0xFFF) & ~0xFFF for s in segs)
        mu.mem_map(0, max_va + 0x10000)
        for s in segs:
            va, fsz, off = int(s["p_vaddr"]), int(s["p_filesz"]), int(s["p_offset"])
            mu.mem_write(va, pa_bytes[off:off + fsz])
        # RELATIVE 重定位 (基址按 0 映射, 直接写 addend)
        from elftools.elf.relocation import RelocationSection
        rel = elf.get_section_by_name(".rela.plt")
        plt = elf.get_section_by_name(".plt")
        syms = list(elf.get_section_by_name(".dynsym").iter_symbols())
        for sec in elf.iter_sections():
            if isinstance(sec, RelocationSection) and sec.name == ".rela.dyn":
                for r in sec.iter_relocations():
                    if r["r_info_type"] == 1027:
                        mu.mem_write(int(r["r_offset"]), struct.pack("<Q", int(r["r_addend"]) & 0xFFFFFFFFFFFFFFFF))
        # 运行时 .data+.bss
        mu.mem_write(rw_vaddr, live_rw)

        STACK, TLS, HEAP, OUT, DONE = 0x40000000, 0x50000000, 0x60000000, 0x60000000, 0x70000000
        mu.mem_map(STACK, 0x400000)
        mu.mem_map(TLS, 0x10000)
        mu.mem_write(TLS + 0x28, struct.pack("<Q", 0x5A5A5A5A5A5A5A5A))
        mu.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS)
        mu.mem_map(HEAP, 0x4000000)
        mu.mem_map(DONE, 0x1000)
        mu.mem_write(DONE, struct.pack("<I", 0xD65F03C0))
        heap_cur = [HEAP + 0x1000]

        plt_lo, plt_hi = int(plt["sh_addr"]), int(plt["sh_addr"]) + int(plt["sh_size"])
        names = {}
        for i, r in enumerate(rel.iter_relocations()):
            stub = plt_lo + 32 + 16 * i
            names[stub] = syms[r["r_info_sym"]].name
            mu.mem_write(int(r["r_offset"]), struct.pack("<Q", stub))

        def cstr(a: int) -> bytes:
            out = b""
            while len(out) < 4096:
                c = bytes(mu.mem_read(a + len(out), 1))
                if c == b"\x00":
                    break
                out += c
            return out

        used = set()

        def do_import(name: str) -> None:
            x0, x1, x2 = (mu.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
            used.add(name)
            ret = 0
            if name in ("memcpy", "memmove", "__memcpy_chk"):
                mu.mem_write(x0, bytes(mu.mem_read(x1, x2)))
                ret = x0
            elif name == "memset":
                mu.mem_write(x0, bytes([x1 & 0xFF]) * x2)
                ret = x0
            elif name == "strlen":
                ret = len(cstr(x0))
            elif name == "malloc":
                ret = heap_cur[0]
                heap_cur[0] += (x0 + 31) & ~15
            elif name == "calloc":
                ret = heap_cur[0]
                heap_cur[0] += (x0 * x1 + 31) & ~15
                mu.mem_write(ret, b"\x00" * (x0 * x1))
            elif name == "free":
                ret = 0
            else:
                raise RuntimeError(f"取密钥函数用到了未模拟的外部函数 {name}")

        def hook_code(uc, address, size, user_data):
            if plt_lo <= address < plt_hi:
                do_import(names.get(address) or names[plt_lo + 32 + ((address - plt_lo - 32) // 16) * 16])
                uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

        # 只在 PLT 区挂钩, 其余指令原生执行
        mu.hook_add(UC_HOOK_CODE, hook_code, begin=plt_lo, end=plt_hi)
        mu.reg_write(UC_ARM64_REG_SP, STACK + 0x300000)
        mu.reg_write(UC_ARM64_REG_LR, DONE)
        mu.reg_write(UC_ARM64_REG_X0, OUT)
        mu.emu_start(key_fn, DONE, count=200_000_000)
        ok = mu.reg_read(UC_ARM64_REG_X0) & 1
        mk = bytes(mu.mem_read(OUT, 32))
    if not ok:
        raise RuntimeError("取密钥函数返回失败 (运行时种子/摘要尚未就绪, 请确认游戏已进入主界面)")
    return {"master_key": mk.hex(), "imports": sorted(used)}


# =============================================================================
# 2. 表文件加解密 (v3: 10704+ | v2: 1.6.91~1.6.1127 | v1: 1.6.55~1.6.61) 与 SplitMix64 text-key 哈希
# =============================================================================

MAGIC_V2 = "v2"   # 固定魔数 HMAC(MK,"check")[:4]
MAGIC_V3 = "v3"   # 按文件名魔数 HMAC(MK,"check:"+name)[:4]  (10704+)


def magic4_of(mk: bytes, name: Optional[str] = None) -> bytes:
    msg = b"check" if name is None else b"check:" + name.encode("utf-8")
    return hmac.new(mk, msg, hashlib.sha256).digest()[:4]


def magic_mode_of(ct: bytes, iv_name: str, mk: bytes) -> Optional[str]:
    """按文件头 4 字节判断封装版本 (v2 固定魔数 / v3 文件名魔数)。"""
    head = ct[:4]
    if head == magic4_of(mk, iv_name):
        return MAGIC_V3
    if head == magic4_of(mk):
        return MAGIC_V2
    return None


def iv_for_name(mk: bytes, iv_name: str) -> bytes:
    return hmac.new(mk, b"iv:" + iv_name.encode("utf-8"), hashlib.sha256).digest()[:16]


def decrypt_v2(ct: bytes, iv_name: str, mk: bytes) -> bytes:
    mode = magic_mode_of(ct, iv_name, mk)
    if mode is None:
        raise ValueError(f"魔数不匹配: got={ct[:4].hex()}, expected v3={magic4_of(mk, iv_name).hex()} / v2={magic4_of(mk).hex()}")
    iv = iv_for_name(mk, iv_name)
    pt = AES.new(mk, AES.MODE_CBC, iv).decrypt(ct[4:])
    pn = pt[-1]
    if not (1 <= pn <= 16 and pt[-pn:] == bytes([pn]) * pn):
        raise ValueError(f"PKCS7 填充校验失败 (pad={pn})")
    return pt[:-pn]


def encrypt_v2(pt: bytes, iv_name: str, mk: bytes, mode: str = MAGIC_V3) -> bytes:
    iv = iv_for_name(mk, iv_name)
    pn = 16 - (len(pt) % 16)
    ct = AES.new(mk, AES.MODE_CBC, iv).encrypt(pt + bytes([pn]) * pn)
    return magic4_of(mk, iv_name if mode == MAGIC_V3 else None) + ct


def decrypt_legacy(ct: bytes) -> bytes:
    pt = AES.new(LEGACY_KEY, AES.MODE_CBC, LEGACY_IV).decrypt(ct)
    pn = pt[-1]
    if 1 <= pn <= 16 and pt[-pn:] == bytes([pn]) * pn:
        return pt[:-pn]
    return pt


def text_key_hash(key_str: str, mk: bytes) -> int:
    """与 libpa 0x3c4cc 完全一致的 64 位 SplitMix64 键名哈希。"""
    tk_digest = hmac.new(mk, b"text-key", hashlib.sha256).digest()
    k0, k1 = struct.unpack_from("<QQ", tk_digest, 0)
    mask = 0xFFFFFFFFFFFFFFFF
    c1, c2, c3 = 0x9E3779B97F4A7C15, 0xBF58476D1CE4E5B9, 0x94D049BB133111EB
    b = key_str.encode("utf-8")
    n = len(b)
    h = ((n * c1) & mask) ^ k0
    for off in range(0, n, 8):
        v = int.from_bytes(b[off:off + 8], "little")
        h ^= v
        h = ((h ^ (h >> 30)) * c2) & mask
        h = ((h ^ (h >> 27)) * c3) & mask
        h = ((h ^ (h >> 31)) + k1) & mask
    h ^= (n ^ k1)
    h = ((h ^ (h >> 30)) * c2) & mask
    h = ((h ^ (h >> 27)) * c3) & mask
    return (h ^ (h >> 31)) & mask


# =============================================================================
# 3. MessagePack LZ4BlockArray & TXT1 / TXT2 编解码
# =============================================================================

def decode_lz4_block_array(raw: bytes) -> bytes:
    arr = msgpack.unpackb(raw, raw=True, strict_map_key=False)
    if not (isinstance(arr, list) and len(arr) >= 2 and isinstance(arr[0], msgpack.ExtType) and arr[0].code == 98):
        raise ValueError("非标准 MessagePack LZ4BlockArray (ext 98)")
    u = msgpack.Unpacker(raw=True)
    u.feed(arr[0].data)
    sizes = list(u)
    if len(sizes) != len(arr) - 1:
        raise ValueError(f"LZ4BlockArray 块数量不匹配: sizes={len(sizes)} vs chunks={len(arr)-1}")
    return b"".join(lz4.block.decompress(c, uncompressed_size=sz) for sz, c in zip(sizes, arr[1:]))


def encode_lz4_block_array(raw: bytes, chunk_size: int = 65536) -> bytes:
    chunks = [raw[i:i + chunk_size] for i in range(0, len(raw), chunk_size)] or [b""]
    sizes_blob = b"".join(msgpack.packb(len(c)) for c in chunks)
    ext = msgpack.ExtType(98, sizes_blob)
    comp_chunks = [
        lz4.block.compress(c, mode="high_compression", compression=9, store_size=False)
        for c in chunks
    ]
    return msgpack.packb([ext] + comp_chunks, use_bin_type=True)


def parse_ui_plaintext(pt: bytes) -> Tuple[bytes, str, dict]:
    """
    解析 UI 表（支持 TXT2、TXT1 与旧版 MessagePack dict）。
    返回: (prefix_header_without_outer_len, fmt, parsed_info)
    """
    # 自动寻找 4 字节 outer_len 位置（满足 off + 4 + olen == len(pt)）
    olen_off = None
    for off in range(16, min(48, len(pt) - 8)):
        olen = struct.unpack_from("<I", pt, off)[0]
        if off + 4 + olen == len(pt) and pt[off + 4] in (0x92, 0x93, 0x94, 0x95, 0xDC, 0xDD):
            olen_off = off
            break
    if olen_off is None:
        raise ValueError(f"无法定位 UI 表 outer_len，pt[:40]={pt[:40].hex()}")

    prefix = pt[:olen_off]
    inner = decode_lz4_block_array(pt[olen_off + 4:])
    obj = msgpack.unpackb(inner, raw=True, strict_map_key=False)

    if isinstance(obj, bytes) and obj[:4] == b"TXT2":
        count, ver = struct.unpack_from("<II", obj, 4)
        hashes = list(struct.unpack_from(f"<{count}Q", obj, 12))
        val_offs = list(struct.unpack_from(f"<{count + 1}I", obj, 12 + count * 8))
        values = [obj[val_offs[i]:val_offs[i + 1]].decode("utf-16-le", "replace") for i in range(count)]
        return prefix, "TXT2", {"ver": ver, "count": count, "hashes": hashes, "values": values}

    if isinstance(obj, bytes) and obj[:4] == b"TXT1":
        count, ver = struct.unpack_from("<II", obj, 4)
        k_offs = list(struct.unpack_from(f"<{count}I", obj, 12))
        v_offs = list(struct.unpack_from(f"<{count}I", obj, 12 + count * 4))
        uniq = sorted(set(v_offs))
        nxt = {uniq[j]: uniq[j + 1] for j in range(len(uniq) - 1)}
        nxt[uniq[-1]] = len(obj)
        keys = [
            obj[k_offs[i]:(k_offs[i + 1] if i + 1 < count else v_offs[0])].decode("utf-8", "replace")
            for i in range(count)
        ]
        values = [obj[v_offs[i]:nxt[v_offs[i]]].decode("utf-16-le", "replace") for i in range(count)]
        return prefix, "TXT1", {"ver": ver, "count": count, "keys": keys, "values": values}

    if isinstance(obj, dict):
        d = {
            (k.decode("utf-8", "replace") if isinstance(k, bytes) else str(k)):
            (v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v))
            for k, v in obj.items()
        }
        return prefix, "MPDICT", {"dict": d}

    raise ValueError(f"未知的 UI 载荷格式: {type(obj).__name__}")


def build_ui_plaintext_txt2(prefix: bytes, ver: int, hashes: List[int], values: List[str]) -> bytes:
    """无长度限制地完整重建 TXT2 明文（含 LZ4BlockArray 封装）。"""
    count = len(hashes)
    assert len(values) == count
    pool_start = 12 + count * 8 + (count + 1) * 4
    val_offs = []
    pool_parts = []
    cur = pool_start
    for v in values:
        val_offs.append(cur)
        vb = v.encode("utf-16-le")
        pool_parts.append(vb)
        cur += len(vb)
    val_offs.append(cur)

    payload = (
        b"TXT2"
        + struct.pack("<II", count, ver)
        + struct.pack(f"<{count}Q", *hashes)
        + struct.pack(f"<{count + 1}I", *val_offs)
        + b"".join(pool_parts)
    )
    inner = msgpack.packb(payload, use_bin_type=True)
    outer = encode_lz4_block_array(inner, chunk_size=65536)
    return prefix + struct.pack("<I", len(outer)) + outer


# =============================================================================
# 4. 自动发现混淆后的 UI 表与剧情分页表
# =============================================================================

def read_textasset_bytes(obj) -> Tuple[str, bytes]:
    d = obj.read()
    s = d.m_Script
    if isinstance(s, str):
        s = s.encode("utf-8", "surrogateescape")
    return d.m_Name, s


def auto_discover_tables(table_dir: str, mk: bytes) -> Dict[str, Optional[str]]:
    """
    在 Packages/table 目录中自动识别（不写死混淆文件名）：
      - ui_table: 包含 TXT2 且行数 > 20,000 的主 UI 表路径
      - paged_story: paged/ 下包含 > 500 个加密 TextAsset 的剧情表路径
    """
    ui_path = None
    paged_path = None

    # 1. 扫描 table/*.client（按文件大小降序，主 UI 表通常最大 > 1.5MB）
    cands = []
    for fn in os.listdir(table_dir):
        fp = os.path.join(table_dir, fn)
        if os.path.isfile(fp) and fn.endswith(".client") and os.path.getsize(fp) > 500_000:
            cands.append((os.path.getsize(fp), fp))
    cands.sort(reverse=True)

    for _, fp in cands:
        try:
            env = UnityPy.load(fp)
            for o in env.objects:
                if o.type.name == "TextAsset":
                    nm, s = read_textasset_bytes(o)
                    if magic_mode_of(s, nm, mk) is None:
                        continue
                    pt = decrypt_v2(s, nm, mk)
                    _, fmt, info = parse_ui_plaintext(pt)
                    if fmt == "TXT2" and info["count"] > 20000:
                        ui_path = fp
                        break
            if ui_path:
                break
        except Exception:
            continue

    # 2. 扫描 table/paged/*（按文件大小降序，剧情分页表通常 > 5MB 且含 > 500 个 TextAsset）
    paged_dir = os.path.join(table_dir, "paged")
    if os.path.isdir(paged_dir):
        pcands = []
        for fn in os.listdir(paged_dir):
            fp = os.path.join(paged_dir, fn)
            if os.path.isfile(fp) and os.path.getsize(fp) > 2_000_000:
                pcands.append((os.path.getsize(fp), fp))
        pcands.sort(reverse=True)
        for _, fp in pcands:
            try:
                env = UnityPy.load(fp)
                tas = [o for o in env.objects if o.type.name == "TextAsset"]
                if len(tas) > 500:
                    # 校验任意一页非 Index 魔数与解密
                    for o in tas[:5]:
                        nm, s = read_textasset_bytes(o)
                        if "Index" in nm:
                            continue
                        if magic_mode_of(s, nm, mk) is not None:
                            pt = decrypt_v2(s, nm, mk)
                            obj = msgpack.unpackb(decode_lz4_block_array(pt), raw=False)
                            if isinstance(obj, dict):
                                paged_path = fp
                                break
                if paged_path:
                    break
            except Exception:
                continue

    return {"ui_table": ui_path, "paged_story": paged_path}


def inspect_unityfs_header(data: bytes) -> dict:
    assert data[:8] == b"UnityFS\x00", "不是合法 UnityFS 容器"
    p = 8
    ver = struct.unpack_from(">I", data, p)[0]; p += 4
    e1 = data.index(b"\x00", p); vp = data[p:e1].decode(); p = e1 + 1
    e2 = data.index(b"\x00", p); ve = data[p:e2].decode(); p = e2 + 1
    sz, cs, us, fl = struct.unpack_from(">qIII", data, p)
    return {"ver": ver, "vplayer": vp, "vengine": ve, "size": sz, "flags": fl}
