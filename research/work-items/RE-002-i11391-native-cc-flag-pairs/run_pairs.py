#!/usr/bin/env python3
"""Controlled one-setting-at-a-time C/C++ flag & feature pair builds for node #115.

Compiles representative vendored C/C++ translation units from five native
libraries statically linked into Linux x86-64 node #115 (RocksDB, Snappy,
bzip2, secp256k1, and tikv-jemalloc-sys) using Ubuntu 24.04 GCC 13.3.0,
changing one flag or crate feature per variant, and matches every emitted
function section against authenticated #115 .eh_frame FDE extents using
tools/byte_progress.py relocation and psABI relaxation verification.

Zero external Python dependencies (stdlib only). Zero network downloads.
Zero execution of target binaries or built code.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents

TARGET = ROOT / "artifacts/node/115/hl-node"
EXPECTED_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_SIZE = 105_896_032

RDB = ROOT / "src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1"
BZ = ROOT / "src/node115-db/vendor/bzip2-sys-0.1.13+1.0.8"
SECP = ROOT / "src/node115-consensus/vendor/secp256k1-sys-0.10.0"
JEM = ROOT / "src/node115-risk-spot-keyed-refresh/vendor/tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7"
ZINC = ROOT / "src/node115-db/vendor/libz-sys-1.1.33/src/zlib"
LZINC = ROOT / "src/node115-db/vendor/lz4-sys-1.11.1+lz4-1.10.0/liblz4/lib"
ZSTDINC = ROOT / "src/node115-db/vendor/zstd-sys-2.2.0+zstd.1.6.0/zstd/lib"
BZINC = BZ / "bzip2-1.0.8"

RDB_UNITS = [
    ("io_posix", RDB / "rocksdb/env/io_posix.cc"),
    ("fs_posix", RDB / "rocksdb/env/fs_posix.cc"),
    ("filter_policy", RDB / "rocksdb/table/block_based/filter_policy.cc"),
    ("status", RDB / "rocksdb/util/status.cc"),
    ("sharded_cache", RDB / "rocksdb/cache/sharded_cache.cc"),
    ("log_reader", RDB / "rocksdb/db/log_reader.cc"),
]

BZ_UNITS = [
    ("bz_blocksort", BZINC / "blocksort.c"),
    ("bz_compress", BZINC / "compress.c"),
    ("bz_decompress", BZINC / "decompress.c"),
    ("bz_bzlib", BZINC / "bzlib.c"),
]

JEM_OBJS = [
    "src/jemalloc.pic.o",
    "src/stats.pic.o",
    "src/prof.pic.o",
    "src/hpdata.pic.o",
    "src/background_thread.pic.o",
    "src/ctl.pic.o",
]

SUPPORTED_RELOC_KINDS = {2, 4, 9, 19, 22, 23, 41, 42}


def parse_elf64_object(path: Path) -> list[dict]:
    """Extract executable function bodies and their ELF64 RELA records from a .o file."""
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError(f"Not an ELF64 LE object: {path}")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = (
            struct.unpack_from("<IIQQQQIIQQ", data, off)
        )
        secs.append({
            "idx": i, "name_off": sh_name, "type": sh_type, "flags": sh_flags,
            "addr": sh_addr, "offset": sh_offset, "size": sh_size,
            "link": sh_link, "info": sh_info, "entsize": sh_entsize,
        })
    shstr = data[secs[e_shstrndx]["offset"]: secs[e_shstrndx]["offset"] + secs[e_shstrndx]["size"]]
    for s in secs:
        end = shstr.index(b"\x00", s["name_off"])
        s["name"] = shstr[s["name_off"]:end].decode("utf-8", "replace")

    syms_by_sec: dict[int, list[tuple[int, int, str, int]]] = defaultdict(list)
    all_syms: list[tuple[str, int, int, int]] = []
    for s in secs:
        if s["type"] == 2:  # SHT_SYMTAB
            str_sec = secs[s["link"]]
            strtab = data[str_sec["offset"]: str_sec["offset"] + str_sec["size"]]
            count = s["size"] // s["entsize"]
            for i in range(count):
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                    "<IBBHQQ", data, s["offset"] + i * s["entsize"]
                )
                end = strtab.index(b"\x00", st_name)
                sname = strtab[st_name:end].decode("utf-8", "replace")
                st_type = st_info & 0xF
                all_syms.append((sname, st_shndx, st_value, st_size))
                if st_type == 2 and st_size > 0 and st_shndx < len(secs):  # STT_FUNC
                    syms_by_sec[st_shndx].append((st_value, st_size, sname, st_info >> 4))
            break

    relas_by_sec: dict[int, list[dict]] = defaultdict(list)
    for s in secs:
        if s["type"] == 4:  # SHT_RELA
            tgt = s["info"]
            count = s["size"] // s["entsize"]
            for i in range(count):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, s["offset"] + i * s["entsize"])
                r_sym = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                sym_name = all_syms[r_sym][0] if r_sym < len(all_syms) else ""
                relas_by_sec[tgt].append({
                    "offset": r_offset, "kind": r_type, "addend": r_addend, "symbol": sym_name
                })

    funcs = []
    for s in secs:
        if not (s["flags"] & 0x4) or s["size"] == 0:
            continue
        sec_bytes = data[s["offset"]: s["offset"] + s["size"]]
        sec_relas = relas_by_sec.get(s["idx"], [])
        sec_syms = syms_by_sec.get(s["idx"], [])
        if sec_syms:
            seen_spans = set()
            for st_val, st_sz, sname, bind in sorted(sec_syms):
                if (st_val, st_sz) in seen_spans:
                    continue
                seen_spans.add((st_val, st_sz))
                body = sec_bytes[st_val: st_val + st_sz]
                if len(body) != st_sz or st_sz == 0:
                    continue
                f_relas = []
                for r in sec_relas:
                    if st_val <= r["offset"] < st_val + st_sz:
                        f_relas.append({
                            "offset": r["offset"] - st_val,
                            "kind": r["kind"],
                            "addend": r["addend"],
                            "symbol": r["symbol"],
                        })
                funcs.append({
                    "unit": path.name,
                    "section": s["name"],
                    "symbol": sname,
                    "bytes": body,
                    "relas": f_relas,
                })
    return funcs


def build_fde_index(target_data: bytes):
    """Build length -> list of (start_va, end_va, fde_bytes) for all #115 native FDEs."""
    e_shoff = struct.unpack_from("<Q", target_data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", target_data, 58)
    def sh(i):
        return struct.unpack_from("<IIQQQQIIQQ", target_data, e_shoff + i * e_shentsize)
    shstr_off = sh(e_shstrndx)[4]
    text_va = text_off = text_sz = 0
    for i in range(e_shnum):
        h = sh(i)
        end = target_data.index(b"\x00", shstr_off + h[0])
        if target_data[shstr_off + h[0]:end] == b".text":
            text_va, text_off, text_sz = h[3], h[4], h[5]
            break

    _summary, fdes, _gaps = fde_extents.fde_extents(target_data)
    by_len: dict[int, list[tuple[int, int, bytes]]] = defaultdict(list)
    native_fdes = 0
    for row in fdes:
        s, e = row["start"], row["end"]
        if 0x5d0ed60 <= s < 0x63f0a00 and text_va <= s < text_va + text_sz:
            off = text_off + (s - text_va)
            b = target_data[off: off + (e - s)]
            by_len[e - s].append((s, e, b))
            native_fdes += 1
    return by_len, native_fdes


def match_func_against_target(src: bytes, relas: list[dict], tgt: bytes) -> dict | None:
    """Try exact tools/byte_progress.compare with automatic psABI relaxation tagging."""
    if len(src) != len(tgt) or len(src) < 16:
        return None
    if any(r["kind"] not in SUPPORTED_RELOC_KINDS for r in relas):
        return None
    rel_rows = []
    plt32_offs = {r["offset"] for r in relas if r["kind"] == 4}
    for r in relas:
        off, kind, addend = r["offset"], r["kind"], r["addend"]
        row = {"offset": off, "width": 4, "kind": kind, "addend": addend}
        if kind in (41, 42):
            if off >= 2 and src[off - 2] != tgt[off - 2]:
                if src[off - 2:off - 1] == b"\x8b" and tgt[off - 2:off - 1] == b"\x8d":
                    row["relaxation"] = "gotpcrelx-mov-lea"
                elif kind == 41 and src[off - 2:off] == b"\xff\x15" and tgt[off - 2:off] == b"\x67\xe8":
                    row["relaxation"] = "gotpcrelx-call"
        elif kind == 19:
            if (off + 8) not in plt32_offs:
                return None
            if off >= 4 and off + 12 <= len(tgt):
                if tgt[off - 4:off + 8] == byte_progress._TLSGD_LE_TARGET:
                    row["relaxation"] = "tlsgd-gd-le"
                elif tgt[off - 4:off + 8] == byte_progress._TLSGD_IE_TARGET:
                    row["relaxation"] = "tlsgd-gd-ie"
                else:
                    return None
            else:
                return None
        elif kind == 22:
            row["relaxation"] = "gottpoff-ie-le"
        rel_rows.append(row)

    try:
        res = byte_progress.compare(src, tgt, rel_rows)
    except ValueError:
        return None
    if not res["relocation_qualified"]:
        return None
    if res["non_relocation_bytes"] < 16 or res["relocation_bytes"] * 2 > len(src):
        return None
    return res


def score_objects(obj_paths: list[Path], by_len: dict[int, list[tuple[int, int, bytes]]],
                  min_len: int = 20) -> dict:
    """Score compiled .o files against #115 native-library FDEs."""
    all_funcs = []
    for p in obj_paths:
        all_funcs.extend(parse_elf64_object(p))

    matched_fdes: dict[int, tuple[int, str, str]] = {}
    matched_funcs = 0
    total_funcs = 0
    sha_hasher = hashlib.sha256()

    for f in sorted(all_funcs, key=lambda x: (x["unit"], x["section"], x["symbol"])):
        b = f["bytes"]
        sha_hasher.update(f["unit"].encode() + b"\0" + f["symbol"].encode() + b"\0" + b)
        if len(b) < min_len:
            continue
        total_funcs += 1
        cands = by_len.get(len(b))
        if not cands:
            continue
        rel_set = set()
        for r in f["relas"]:
            o = r["offset"]
            for i in range(max(0, o - 4), min(len(b), o + 12)):
                rel_set.add(i)
        probe_idx = [i for i in range(len(b)) if i not in rel_set][:6]
        hit = False
        for s_va, e_va, t_bytes in cands:
            if any(b[i] != t_bytes[i] for i in probe_idx):
                continue
            res = match_func_against_target(b, f["relas"], t_bytes)
            if res is not None:
                hit = True
                if s_va not in matched_fdes:
                    matched_fdes[s_va] = (len(b), f["unit"], f["symbol"])
        if hit:
            matched_funcs += 1

    return {
        "compiled_funcs_ge_min": total_funcs,
        "matched_compiled_funcs": matched_funcs,
        "matched_fdes": len(matched_fdes),
        "matched_fde_bytes": sum(v[0] for v in matched_fdes.values()),
        "code_sha256": sha_hasher.hexdigest(),
        "fde_starts": sorted(matched_fdes.keys()),
        "fde_map": {hex(k): {"len": v[0], "unit": v[1], "symbol": v[2]} for k, v in sorted(matched_fdes.items())},
    }


def run_cmd(cmd: list[str], cwd: Path | None = None, env: dict | None = None):
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"Command failed ({r.returncode}): {' '.join(cmd)}\nSTDOUT:\n{r.stdout[-1000:]}\nSTDERR:\n{r.stderr[-1000:]}")


def build_suite_a_variant(out_dir: Path, name: str, opts: dict) -> list[Path]:
    vdir = out_dir / "suite_a" / name
    vdir.mkdir(parents=True, exist_ok=True)
    opt_flag = opts.get("opt", "-O3")
    pic_flag = opts.get("pic", "-fPIC")
    extra_all = opts.get("extra_all", [])
    extra_cxx = opts.get("extra_cxx", [])
    extra_rdb = opts.get("extra_rdb", [])
    func_secs = opts.get("func_sections", True)
    sec_flags = ["-ffunction-sections", "-fdata-sections"] if func_secs else []
    common = [opt_flag, *sec_flags, *([pic_flag] if pic_flag else []), "-m64", *extra_all]

    jobs = []
    rdb_std = opts.get("rdb_std", "-std=c++17")
    rdb_ndebug = ["-DNDEBUG=1"] if opts.get("ndebug", True) else []
    rdb_comp = (
        ["-DSNAPPY=1", "-DLZ4=1", "-DZSTD=1", "-DZLIB=1", "-DBZIP2=1"]
        if opts.get("rdb_comp", True) else []
    )
    rdb_base = [
        "g++", *common, *extra_cxx, *extra_rdb,
        "-I", str(RDB / "rocksdb/include"), "-I", str(RDB / "rocksdb"),
        "-I", str(RDB / "rocksdb/third-party/gtest-1.8.1/fused-src"),
        "-I", str(RDB / "snappy"), "-I", str(RDB),
        "-I", str(LZINC), "-I", str(ZSTDINC), "-I", str(ZINC), "-I", str(BZINC),
        *rdb_comp, *rdb_ndebug,
        "-DOS_LINUX", "-DROCKSDB_PLATFORM_POSIX", "-DROCKSDB_LIB_IO_POSIX",
        "-DROCKSDB_SUPPORT_THREAD_LOCAL", rdb_std, "-msse2",
    ]
    for uname, src in RDB_UNITS:
        obj = vdir / f"rdb_{uname}.o"
        jobs.append((rdb_base + ["-c", str(src), "-o", str(obj)], obj))

    snappy_std = opts.get("snappy_std", "-std=c++11")
    snappy_obj = vdir / "snappy.o"
    jobs.append((
        ["g++", *common, *extra_cxx, "-I", str(RDB / "snappy"), "-I", str(RDB),
         *rdb_ndebug, snappy_std, "-c", str(RDB / "snappy/snappy.cc"), "-o", str(snappy_obj)],
        snappy_obj,
    ))

    bz_stdio = ["-DBZ_NO_STDIO"] if opts.get("bz_no_stdio", True) else []
    for uname, src in BZ_UNITS:
        obj = vdir / f"{uname}.o"
        jobs.append((
            ["gcc", *common, "-I", str(BZINC), "-D_FILE_OFFSET_BITS=64", *bz_stdio,
             "-c", str(src), "-o", str(obj)],
            obj,
        ))

    secp_rec = ["-DENABLE_MODULE_RECOVERY=1"] if opts.get("secp_recovery", True) else []
    if opts.get("secp_lowmemory", False):
        secp_win = ["-DECMULT_GEN_PREC_BITS=2", "-DECMULT_WINDOW_SIZE=4"]
    else:
        secp_win = ["-DECMULT_GEN_PREC_BITS=4", "-DECMULT_WINDOW_SIZE=15"]
    secp_cb = ["-DUSE_EXTERNAL_DEFAULT_CALLBACKS=1"] if opts.get("secp_ext_cb", True) else []
    secp_obj = vdir / "secp256k1.o"
    jobs.append((
        ["gcc", *common,
         "-I", str(SECP / "depend/secp256k1"),
         "-I", str(SECP / "depend/secp256k1/include"),
         "-I", str(SECP / "depend/secp256k1/src"),
         "-I", str(SECP / "wasm/wasm-sysroot"),
         "-DSECP256K1_API=", "-DENABLE_MODULE_ECDH=1", "-DENABLE_MODULE_SCHNORRSIG=1",
         "-DENABLE_MODULE_EXTRAKEYS=1", "-DENABLE_MODULE_ELLSWIFT=1", "-Dprintf(...)=",
         *secp_win, *secp_cb, *secp_rec,
         "-c", str(SECP / "depend/secp256k1/src/secp256k1.c"), "-o", str(secp_obj)],
        secp_obj,
    ))

    with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as ex:
        futs = [ex.submit(run_cmd, cmd) for cmd, _ in jobs]
        for fut in futs:
            fut.result()
    return [obj for _, obj in jobs]


def build_suite_b_variant(out_dir: Path, name: str, opts: dict) -> list[Path]:
    vdir = out_dir / "suite_b" / name
    if vdir.exists():
        shutil.rmtree(vdir)
    shutil.copytree(JEM / "jemalloc", vdir)
    shutil.copy2(JEM / "configure/configure", vdir / "configure")

    opt_flag = opts.get("opt", "-O3")
    extra_cflags = opts.get("extra_cflags", [])
    cflags = " ".join([opt_flag, "-ffunction-sections", "-fdata-sections", "-fPIC", "-m64", *extra_cflags])

    cfg_cmd = [
        "sh", "./configure",
        "--with-version=5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7",
        "--disable-cxx", "--enable-doc=no", "--enable-shared=no",
        "--with-private-namespace=_rjem_",
        "--host=x86_64-unknown-linux-gnu", "--build=x86_64-unknown-linux-gnu",
    ]
    if opts.get("prefix", True):
        cfg_cmd.append("--with-jemalloc-prefix=_rjem_")
    if opts.get("stats", True):
        cfg_cmd.append("--enable-stats")
    else:
        cfg_cmd.append("--disable-stats")
    if opts.get("prof", True):
        cfg_cmd.append("--enable-prof")
    if opts.get("disable_ie_tls", False):
        cfg_cmd.append("--disable-initial-exec-tls")
    if opts.get("malloc_conf"):
        cfg_cmd.append(f"--with-malloc-conf={opts['malloc_conf']}")
    if opts.get("debug", False):
        cfg_cmd.append("--enable-debug")
    if opts.get("disable_cache_oblivious", False):
        cfg_cmd.append("--disable-cache-oblivious")

    env = dict(os.environ)
    env["CC"] = "gcc"
    env["CFLAGS"] = cflags
    env["LDFLAGS"] = cflags
    env["CPPFLAGS"] = cflags
    run_cmd(cfg_cmd, cwd=vdir, env=env)
    run_cmd(["make", f"-j{os.cpu_count() or 4}", *JEM_OBJS], cwd=vdir, env=env)
    return [vdir / obj for obj in JEM_OBJS]


SUITE_A_VARIANTS = [
    ("base", "Ubuntu 24.04 GCC 13.3.0 + cc-rs release defaults", {}),
    ("O2", "-O2 instead of -O3", {"opt": "-O2"}),
    ("O1", "-O1 instead of -O3", {"opt": "-O1"}),
    ("Os", "-Os instead of -O3", {"opt": "-Os"}),
    ("no-cet", "-fcf-protection=none (drops endbr64)", {"extra_all": ["-fcf-protection=none"]}),
    ("no-ssp", "-fno-stack-protector", {"extra_all": ["-fno-stack-protector"]}),
    ("ssp-basic", "-fstack-protector (basic instead of strong)", {"extra_all": ["-fno-stack-protector", "-fstack-protector"]}),
    ("ssp-all", "-fstack-protector-all", {"extra_all": ["-fstack-protector-all"]}),
    ("fortify0", "-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0", {"extra_all": ["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0"]}),
    ("fortify2", "-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2", {"extra_all": ["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2"]}),
    ("fno-omit-fp", "-fno-omit-frame-pointer", {"extra_all": ["-fno-omit-frame-pointer"]}),
    ("fpie", "-fPIE instead of -fPIC", {"pic": "-fPIE"}),
    ("no-pic", "-fno-PIC instead of -fPIC", {"pic": "-fno-PIC"}),
    ("mpopcnt", "-mpopcnt", {"extra_all": ["-mpopcnt"]}),
    ("march-v2", "-march=x86-64-v2", {"extra_all": ["-march=x86-64-v2"]}),
    ("march-v3", "-march=x86-64-v3", {"extra_all": ["-march=x86-64-v3"]}),
    ("rocksdb-sse42", "RocksDB -msse4.2 -DHAVE_SSE42=1", {"extra_rdb": ["-msse4.2", "-DHAVE_SSE42=1"]}),
    ("no-exceptions", "-fno-exceptions (C++ units)", {"extra_cxx": ["-fno-exceptions"]}),
    ("no-rtti", "-fno-rtti (C++ units)", {"extra_cxx": ["-fno-rtti"]}),
    ("use-rtti", "RocksDB -DUSE_RTTI=1 feature", {"extra_rdb": ["-DUSE_RTTI=1"]}),
    ("no-ndebug", "omit -DNDEBUG=1 (RocksDB/Snappy assertions on)", {"ndebug": False}),
    ("cxx20", "RocksDB -std=c++20 instead of -std=c++17", {"rdb_std": "-std=c++20"}),
    ("snappy-cxx17", "Snappy -std=c++17 instead of -std=c++11", {"snappy_std": "-std=c++17"}),
    ("no-func-sections", "omit -ffunction-sections -fdata-sections", {"func_sections": False}),
    ("rocksdb-no-comp", "RocksDB without SNAPPY/LZ4/ZSTD/ZLIB/BZIP2 defines", {"rdb_comp": False}),
    ("secp-no-recovery", "secp256k1 without ENABLE_MODULE_RECOVERY=1", {"secp_recovery": False}),
    ("secp-lowmemory", "secp256k1 lowmemory feature (window=4, prec=2)", {"secp_lowmemory": True}),
    ("bzip2-with-stdio", "bzip2 without -DBZ_NO_STDIO", {"bz_no_stdio": False}),
]

SUITE_B_VARIANTS = [
    ("base", "tikv-jemalloc-sys 0.6.1 [stats, profiling, bg-runtime, _rjem_, IE-TLS]", {}),
    ("no-stats", "--disable-stats", {"stats": False}),
    ("no-prof", "omit --enable-prof", {"prof": False}),
    ("unprefixed", "omit --with-jemalloc-prefix=_rjem_", {"prefix": False}),
    ("disable-ie-tls", "--disable-initial-exec-tls", {"disable_ie_tls": True}),
    ("bg-false", "--with-malloc-conf=background_thread:false", {"malloc_conf": "background_thread:false"}),
    ("bg-true", "--with-malloc-conf=background_thread:true", {"malloc_conf": "background_thread:true"}),
    ("enable-debug", "--enable-debug", {"debug": True}),
    ("disable-cache-oblivious", "--disable-cache-oblivious", {"disable_cache_oblivious": True}),
    ("O2", "jemalloc -O2 instead of -O3", {"opt": "-O2"}),
    ("no-cet", "jemalloc -fcf-protection=none", {"extra_cflags": ["-fcf-protection=none"]}),
    ("no-ssp", "jemalloc -fno-stack-protector", {"extra_cflags": ["-fno-stack-protector"]}),
    ("ssp-all", "jemalloc -fstack-protector-all", {"extra_cflags": ["-fstack-protector-all"]}),
    ("fortify0", "jemalloc -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0", {"extra_cflags": ["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0"]}),
    ("fortify2", "jemalloc -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2", {"extra_cflags": ["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2"]}),
    ("fno-omit-fp", "jemalloc -fno-omit-frame-pointer", {"extra_cflags": ["-fno-omit-frame-pointer"]}),
    ("mpopcnt", "jemalloc -mpopcnt", {"extra_cflags": ["-mpopcnt"]}),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--json", type=Path)
    ap.add_argument("--suite", choices=["a", "b", "both"], default="both")
    args = ap.parse_args()

    target_data = TARGET.read_bytes()
    digest = hashlib.sha256(target_data).hexdigest()
    assert len(target_data) == EXPECTED_SIZE and digest == EXPECTED_SHA256, "target mismatch"
    by_len, native_fdes = build_fde_index(target_data)
    print(f"Loaded target #115 ({native_fdes} FDEs in 0x5d0ed60..0x63f0a00)", flush=True)

    result = {"target_sha256": digest, "native_fde_count": native_fdes, "suite_a": {}, "suite_b": {}}

    if args.suite in ("a", "both"):
        print("\n=== SUITE A: RocksDB + Snappy + bzip2 + secp256k1 ===", flush=True)
        base_set = set()
        for name, desc, opts in SUITE_A_VARIANTS:
            objs = build_suite_a_variant(args.out, name, opts)
            sc = score_objects(objs, by_len)
            s = set(sc["fde_starts"])
            if name == "base":
                base_set = s
            lost = len(base_set - s)
            gained = len(s - base_set)
            by_lib = defaultdict(int)
            for info in sc["fde_map"].values():
                u = info["unit"]
                if u.startswith("rdb_"): lib = "rocksdb"
                elif u.startswith("bz_"): lib = "bzip2"
                elif u == "snappy.o": lib = "snappy"
                else: lib = "secp256k1"
                by_lib[lib] += 1
            mf = sc["matched_fdes"]
            mb = sc["matched_fde_bytes"]
            print(f"  {name:18s}: FDEs={mf:4d} ({mb:7d} B)  lost={lost:4d}  gained={gained:3d}  libs={dict(by_lib)}", flush=True)
            result["suite_a"][name] = {
                "description": desc,
                "matched_fdes": mf,
                "matched_fde_bytes": mb,
                "compiled_funcs_ge_min": sc["compiled_funcs_ge_min"],
                "matched_compiled_funcs": sc["matched_compiled_funcs"],
                "lost_vs_base": lost,
                "gained_vs_base": gained,
                "by_lib": dict(by_lib),
                "code_sha256": sc["code_sha256"],
                "lost_sample": [hex(x) for x in sorted(base_set - s)[:8]],
                "gained_sample": [hex(x) for x in sorted(s - base_set)[:8]],
            }

    if args.suite in ("b", "both"):
        print("\n=== SUITE B: tikv-jemalloc-sys 0.6.1 ===", flush=True)
        base_set = set()
        for name, desc, opts in SUITE_B_VARIANTS:
            objs = build_suite_b_variant(args.out, name, opts)
            sc = score_objects(objs, by_len)
            s = set(sc["fde_starts"])
            if name == "base":
                base_set = s
            lost = len(base_set - s)
            gained = len(s - base_set)
            mf = sc["matched_fdes"]
            mb = sc["matched_fde_bytes"]
            print(f"  {name:24s}: FDEs={mf:4d} ({mb:7d} B)  lost={lost:4d}  gained={gained:3d}", flush=True)
            result["suite_b"][name] = {
                "description": desc,
                "matched_fdes": mf,
                "matched_fde_bytes": mb,
                "compiled_funcs_ge_min": sc["compiled_funcs_ge_min"],
                "matched_compiled_funcs": sc["matched_compiled_funcs"],
                "lost_vs_base": lost,
                "gained_vs_base": gained,
                "code_sha256": sc["code_sha256"],
                "lost_sample": [hex(x) for x in sorted(base_set - s)[:8]],
                "gained_sample": [hex(x) for x in sorted(s - base_set)[:8]],
            }

    if args.json:
        args.json.write_text(json.dumps(result, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
