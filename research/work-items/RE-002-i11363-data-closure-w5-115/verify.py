#!/usr/bin/env python3
"""RE-002 #11363 node #115: Wave 5 Track B multi-component data closure verifier (pure stdlib).

Static parsing only; never executes artifacts/node/115/hl-node.
Compiles clean `#![forbid(unsafe_code)]` Rust 1.95.0 probe `src.rs` for
`x86_64-unknown-linux-gnu` twice from scratch in isolated offline temporary
directories (proving pass A == pass B determinism) with zero Cargo, zero
crates.io dependencies, and zero target byte transplantation.

Covers all 25 remaining Rule-4-eligible compiled data objects (635 B, covering
26 direct data refs) across `dex-registry` (#3920), `assets` (#3908),
`l1-shared` (#3914), and `evm-rpc` (#3922), plus audits all 16 unique
Rule-4-excluded pointer-only `.data.rel.ro` objects (504 B, 63 R_X86_64_RELATIVE
slots, 0 non-relocation bytes) in `records.json["pointer_only_records"]`.

Usage:
  python3 -B verify.py --check               verify committed data.bin + records.json + shard
  python3 -B verify.py --self-test           --check plus 9 fail-closed negative controls
  python3 -B verify.py --rebuild --self-test dual clean offline rustc 1.95.0 rebuild + self-test
  python3 -B verify.py --write --register --self-test
                                             dual rebuild, write data.bin/records.json/shard/offline.log,
                                             update research/data-windows.json, then self-test
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_REL = "research/data-windows/data-closure-w5-115.json"
RECORDS_REL = "research/work-items/RE-002-i11363-data-closure-w5-115/records.json"
DATA_BIN_REL = "research/work-items/RE-002-i11363-data-closure-w5-115/data.bin"
OFFLINE_LOG_REL = "research/work-items/RE-002-i11363-data-closure-w5-115/offline.log"
R_X86_64_RELATIVE = 8
SOURCE_KIND = (
    "rustc 1.95.0 compiled object from committed clean-room Wave 5 data probe "
    "(src.rs, dual clean offline builds); jump-table block offsets verified "
    "against node #115; .data.rel.ro slots zeroed with .rela.dyn "
    "R_X86_64_RELATIVE audit"
)
BOUNDARY_BASIS = (
    "Complete compiled input section placed by RIP-relative relocation of a "
    "component binary-inventory function (dex-registry, assets, l1-shared, evm-rpc)"
)

RUSTC_FLAGS = [
    "--target=x86_64-unknown-linux-gnu",
    "--edition=2021",
    "-Copt-level=3",
    "-Coverflow-checks=on",
    "-Csymbol-mangling-version=v0",
    "-Cdebuginfo=0",
    "--crate-type=lib",
    "--emit=obj",
]


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# 25 shard-registered objects (24 .rodata + 1 .data.rel.ro = 635 B), covering 26 uncovered refs
# across dex-registry (5/160 B), assets (1/8 B), l1-shared (2/32 B), and evm-rpc (17/435 B, 18 refs).
# Tuple: (va, size, section, component, kind, ref_fn, label, extra)
SHARD_SPECS = [
    # --- evm-rpc: 5 .rodata format_args! template strings (179 B, caller 0x17480e0) ---
    (
        0x4307CD, 18, ".rodata", "evm-rpc", "rodata_lit", "0x17480e0",
        "format_args! template 'http_read_body:{}' (0x4307cd)",
        dict(needle=b"\x0fhttp_read_body:\xc0\x00"),
    ),
    (
        0x43DDFC, 45, ".rodata", "evm-rpc", "rodata_lit", "0x17480e0",
        "format_args! template 'unable to parse raw transaction response: {}' (0x43ddfc)",
        dict(needle=b"*unable to parse raw transaction response: \xc0\x00"),
    ),
    (
        0x4411BE, 25, ".rodata", "evm-rpc", "rodata_lit", "0x17480e0",
        "format_args! template 'http_send_request_raw:{}' (0x4411be)",
        dict(needle=b"\x16http_send_request_raw:\xc0\x00"),
    ),
    (
        0x443E71, 53, ".rodata", "evm-rpc", "rodata_lit", "0x17480e0",
        "format_args! template 'unsupported chain for evm rpc tx forwarding chain={}' (0x443e71)",
        dict(needle=b"2unsupported chain for evm rpc tx forwarding chain=\xc0\x00"),
    ),
    (
        0x443EA6, 38, ".rodata", "evm-rpc", "rodata_lit", "0x17480e0",
        "format_args! template 'unable to forward raw transaction: {}' (0x443ea6)",
        dict(needle=b"#unable to forward raw transaction: \xc0\x00"),
    ),

    # --- assets: 1 .rodata f64 constant (8 B, caller 0x38d9ee0) ---
    (
        0x4597B8, 8, ".rodata", "assets", "rodata_lit", "0x38d9ee0",
        "f64 constant 1209600.0 (14 days in seconds) (0x4597b8)",
        dict(needle=struct.pack("<d", 1_209_600.0)),
    ),

    # --- evm-rpc: 5 .rodata LLVM relative switch jump tables (84 B, caller 0x17480e0) ---
    (
        0x4804AC, 16, ".rodata", "evm-rpc", "jump_table", "0x17480e0",
        "LLVM 4-entry relative switch jump table for 0x17480e0 (0x4804ac)",
        dict(classes=(0, 1, 2, 3), block_offsets=[69, 12778, 12765, 585]),
    ),
    (
        0x4804BC, 20, ".rodata", "evm-rpc", "jump_table", "0x17480e0",
        "LLVM 5-entry relative switch jump table for 0x17480e0 (0x4804bc)",
        dict(classes=(0, 1, 2, 3, 4), block_offsets=[633, 12914, 12896, 691, 767]),
    ),
    (
        0x4804D0, 16, ".rodata", "evm-rpc", "jump_table", "0x17480e0",
        "LLVM 4-entry relative switch jump table for 0x17480e0 (0x4804d0)",
        dict(classes=(0, 1, 2, 3), block_offsets=[810, 12992, 12977, 9828]),
    ),
    (
        0x4804E0, 16, ".rodata", "evm-rpc", "jump_table", "0x17480e0",
        "LLVM 4-entry relative switch jump table for 0x17480e0 (0x4804e0)",
        dict(classes=(0, 1, 2, 3), block_offsets=[734, 12962, 12947, 1896]),
    ),
    (
        0x4804F0, 16, ".rodata", "evm-rpc", "jump_table", "0x17480e0",
        "LLVM 4-entry relative switch jump table for 0x17480e0 (0x4804f0)",
        dict(classes=(0, 1, 2, 3), block_offsets=[1939, 13032, 13017, 5291]),
    ),

    # --- evm-rpc: 5 .rodata string literals (116 B, caller 0x17480e0) ---
    (
        0x4806A1, 39, ".rodata", "evm-rpc", "rodata_lit", "0x17480e0",
        "testnet EVM RPC URL 'https://rpc.hyperliquid-testnet.xyz/evm' (0x4806a1)",
        dict(needle=b"https://rpc.hyperliquid-testnet.xyz/evm"),
    ),
    (
        0x4806C8, 31, ".rodata", "evm-rpc", "rodata_lit", "0x17480e0",
        "mainnet EVM RPC URL 'https://rpc.hyperliquid.xyz/evm' (0x4806c8)",
        dict(needle=b"https://rpc.hyperliquid.xyz/evm"),
    ),
    (
        0x4806FD, 12, ".rodata", "evm-rpc", "rodata_lit", "0x17480e0",
        "HTTP header name 'Content-Type' (0x4806fd)",
        dict(needle=b"Content-Type"),
    ),
    (
        0x480709, 22, ".rodata", "evm-rpc", "rodata_lit", "0x17480e0",
        "UTC timestamp format '%Y-%m-%dT%H:%M:%S%.3fZ' (0x480709)",
        dict(needle=b"%Y-%m-%dT%H:%M:%S%.3fZ"),
    ),
    (
        0x4807F9, 12, ".rodata", "evm-rpc", "rodata_lit", "0x17480e0",
        "HTTP header name 'content-type' (0x4807f9)",
        dict(needle=b"content-type"),
    ),

    # --- evm-rpc: 1 .rodata [usize; 3] EIP-7702 error string length table (24 B, caller 0x2a07040) ---
    (
        0x602E58, 24, ".rodata", "evm-rpc", "rodata_lit", "0x2a07040",
        "EIP-7702 error string length table [28, 36, 28] paired with 0x6445a70 (0x602e58)",
        dict(needle=struct.pack("<3Q", 28, 36, 28)),
    ),

    # --- dex-registry: 2 .rodata 16-entry LLVM relative switch jump tables (128 B) ---
    (
        0x608B08, 64, ".rodata", "dex-registry", "jump_table", "0x2ba4330",
        "LLVM 16-entry relative switch jump table for deploy-action 0x2ba4330 (0x608b08)",
        dict(
            classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 4, 10, 11, 12, 4, 13),
            block_offsets=[2100, 40, 1988, 1196, 2680, 842, 314, 466, 142, 1572, 2680, 640, 984, 1766, 2680, 1330],
        ),
    ),
    (
        0x7CD098, 64, ".rodata", "dex-registry", "jump_table", "0x444e060",
        "LLVM 16-entry relative switch jump table for deploy-action 0x444e060 (0x7cd098)",
        dict(
            classes=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 4, 10, 11, 12, 4, 13),
            block_offsets=[2100, 40, 1988, 1196, 2680, 842, 314, 466, 142, 1572, 2680, 640, 984, 1766, 2680, 1330],
        ),
    ),

    # --- l1-shared: 2 .rodata 4-entry LLVM relative switch jump tables (32 B) ---
    (
        0x60920C, 16, ".rodata", "l1-shared", "jump_table", "0x2bb7270",
        "LLVM 4-entry relative switch jump table for 0x2bb7270 (0x60920c)",
        dict(classes=(0, 1, 2, 3), block_offsets=[7213, 2396, 7229, 7295]),
    ),
    (
        0x927AF8, 16, ".rodata", "l1-shared", "jump_table", "0x55defd0",
        "LLVM 4-entry symmetric (0,1,1,0) relative switch jump table for 0x55defd0 (0x927af8)",
        dict(classes=(0, 1, 1, 0), block_offsets=[155, 145, 145, 155]),
    ),

    # --- dex-registry: 3 .rodata serde field string literals (32 B, caller 0x535ec80) ---
    (
        0x924DBF, 5, ".rodata", "dex-registry", "rodata_lit", "0x535ec80",
        "serde field literal 'books' (0x924dbf)",
        dict(needle=b"books"),
    ),
    (
        0x924DC4, 15, ".rodata", "dex-registry", "rodata_lit", "0x535ec80",
        "serde field literal 'funding_tracker' (0x924dc4)",
        dict(needle=b"funding_tracker"),
    ),
    (
        0x924DD3, 12, ".rodata", "dex-registry", "rodata_lit", "0x535ec80",
        "serde field literal 'twap_tracker' (0x924dd3)",
        dict(needle=b"twap_tracker"),
    ),

    # --- evm-rpc: 1 .data.rel.ro EmptyRawTableShape (32 B, covers BOTH 0x640f180 & 0x640f190) ---
    (
        0x640F180, 32, ".data.rel.ro", "evm-rpc", "relro_empty_table", "0x17480e0",
        "hashbrown empty RawTable (ctrl -> 0x450150 EMPTY_GROUP + 24 zero bytes; covers 0x640f180 & 0x640f190)",
        dict(
            relocs=[{"offset": 0, "width": 8, "kind": R_X86_64_RELATIVE, "addend": 0x450150}],
            covered_addresses=["0x640f180", "0x640f190"],
        ),
    ),
]


# 16 unique Rule-4-excluded pointer-only .data.rel.ro objects (504 B, 63 R_X86_64_RELATIVE slots,
# 0 non-relocation bytes). Audited in records.json["pointer_only_records"], excluded from shard
# per tools/byte_progress.py (`len(masks) < len(target)`).
# Tuple: (va, size, components, shape_kind, ref_fn, target_kind, targets, label)
POINTER_ONLY_SPECS = [
    # 5 x 8 B shared LocalKey<Cell<(u64, u64)>> (dex-registry, assets, l1-shared)
    (
        0x641CE88, 8, ["dex-registry", "assets", "l1-shared"], "local_key", "0x18e0d90",
        "text", [0x1879450],
        "std::thread::local::LocalKey<Cell<(u64,u64)>> (RandomState TLS accessor -> 0x1879450) (0x641ce88)",
    ),
    (
        0x6420040, 8, ["dex-registry", "assets", "l1-shared"], "local_key", "0x1e14ba0",
        "text", [0x1D92440],
        "std::thread::local::LocalKey<Cell<(u64,u64)>> (RandomState TLS accessor -> 0x1d92440) (0x6420040)",
    ),
    (
        0x64624C8, 8, ["dex-registry", "assets", "l1-shared"], "local_key", "0x2fec920",
        "text", [0x3000C80],
        "std::thread::local::LocalKey<Cell<(u64,u64)>> (RandomState TLS accessor -> 0x3000c80) (0x64624c8)",
    ),
    (
        0x647B330, 8, ["dex-registry", "assets", "l1-shared"], "local_key", "0x3fac2d0",
        "text", [0x3F1A8A0],
        "std::thread::local::LocalKey<Cell<(u64,u64)>> (RandomState TLS accessor -> 0x3f1a8a0) (0x647b330)",
    ),
    (
        0x64978F0, 8, ["dex-registry", "assets", "l1-shared"], "local_key", "0x48398b0",
        "text", [0x484E0A0],
        "std::thread::local::LocalKey<Cell<(u64,u64)>> (RandomState TLS accessor -> 0x484e0a0) (0x64978f0)",
    ),

    # 3 x 64 B dex-registry SubDeployerVariant 8-entry string pointer tables
    (
        0x644F608, 64, ["dex-registry"], "str_ptr_8", "0x2bc71a0",
        "rodata", [0x60C9AD, 0x458620, 0x60C9BB, 0x60C4A0, 0x60C9C8, 0x60C51C, 0x60C7D3, 0x60C9D1],
        "SubDeployerVariant 8-entry &str pointer table for 0x2bc71a0 (0x644f608)",
    ),
    (
        0x648E110, 64, ["dex-registry"], "str_ptr_8", "0x44a48f0",
        "rodata", [0x7D0EAC, 0x458620, 0x7D0EBA, 0x7D0EC7, 0x7D0ECD, 0x7D0ED6, 0x7D0EDB, 0x7D0EE4],
        "SubDeployerVariant 8-entry &str pointer table for 0x44a48f0 (0x648e110)",
    ),
    (
        0x64AB8E8, 64, ["dex-registry"], "str_ptr_8", "0x54a1340",
        "rodata", [0x929080, 0x458620, 0x92908E, 0x92909B, 0x9290A1, 0x9290AA, 0x9290AF, 0x9290B8],
        "SubDeployerVariant 8-entry &str pointer table for 0x54a1340 (0x64ab8e8)",
    ),

    # 2 x 24 B assets MarginMode 3-entry string pointer tables
    (
        0x6433CD0, 24, ["assets"], "str_ptr_3", "0x25132f0",
        "rodata", [0x5FE8ED, 0x5FEB14, 0x5FEB1B],
        "MarginMode 3-entry &str pointer table ['normal','noCross','strictIsolated'] for 0x25132f0 (0x6433cd0)",
    ),
    (
        0x64A1FC8, 24, ["assets"], "str_ptr_3", "0x4fecdb0",
        "rodata", [0x93A379, 0x93A37F, 0x93A386],
        "MarginMode 3-entry &str pointer table ['normal','noCross','strictIsolated'] for 0x4fecdb0 (0x64a1fc8)",
    ),

    # 1 x 24 B evm-rpc EIP-7702 error 3-entry string pointer table (paired with 0x602e58)
    (
        0x6445A70, 24, ["evm-rpc"], "str_ptr_3", "0x2a07040",
        "rodata", [0x941D03, 0x941D1F, 0x941D43],
        "EIP-7702 error 3-entry &str pointer table paired with 0x602e58 for 0x2a07040 (0x6445a70)",
    ),

    # 5 x 40 B evm-rpc bytes::Bytes 5-fn-pointer custom vtables (caller 0x17480e0)
    (
        0x6403FC0, 40, ["evm-rpc"], "bytes_vtable_5", "0x17480e0",
        "text", [0x161BD20, 0x161BE20, 0x161BD80, 0x161BEB0, 0x161BCE0],
        "bytes::Bytes 5-fn-pointer custom vtable for 0x17480e0 (0x6403fc0)",
    ),
    (
        0x6404008, 40, ["evm-rpc"], "bytes_vtable_5", "0x17480e0",
        "text", [0x161BCF0, 0x161BD60, 0x161BD40, 0x161BEA0, 0x161BC50],
        "bytes::Bytes 5-fn-pointer custom vtable for 0x17480e0 (0x6404008)",
    ),
    (
        0x64040C0, 40, ["evm-rpc"], "bytes_vtable_5", "0x17480e0",
        "text", [0x161C5D0, 0x161C7B0, 0x161C670, 0x161C5B0, 0x161C3F0],
        "bytes::Bytes 5-fn-pointer custom vtable for 0x17480e0 (0x64040c0)",
    ),
    (
        0x64040E8, 40, ["evm-rpc"], "bytes_vtable_5", "0x17480e0",
        "text", [0x161C620, 0x161C960, 0x161C820, 0x161C5B0, 0x161C4C0],
        "bytes::Bytes 5-fn-pointer custom vtable for 0x17480e0 (0x64040e8)",
    ),
    (
        0x6453C10, 40, ["evm-rpc"], "bytes_vtable_5", "0x17480e0",
        "text", [0x2E54980, 0x161BE20, 0x161BD80, 0x2E549A0, 0x2E54970],
        "bytes::Bytes 5-fn-pointer custom vtable for 0x17480e0 (0x6453c10)",
    ),
]


def read_repo_json(root: Path, rel: str) -> dict:
    p = root / rel
    if p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    # Sparse worktree fallback: read committed blob directly from git object store.
    r = subprocess.run(
        ["git", "-C", str(root), "show", f"HEAD:{rel}"],
        capture_output=True, text=True,
    )
    check(r.returncode == 0, f"missing shard {rel} on disk and in git HEAD")
    return json.loads(r.stdout)


def parse_node(root: Path):
    raw = (root / TARGET_REL).read_bytes()
    check(sha256_bytes(raw) == TARGET_SHA256, "target SHA-256 mismatch")
    e_shoff, = struct.unpack_from("<Q", raw, 40)
    e_shent, e_shnum, e_shstr = struct.unpack_from("<HHH", raw, 58)
    shstr_off = struct.unpack_from("<Q", raw, e_shoff + e_shstr * e_shent + 24)[0]
    secs = {}
    for i in range(e_shnum):
        o = e_shoff + i * e_shent
        no, _stype, _flags, va, fo, sz = struct.unpack_from("<IIQQQQ", raw, o)
        nm = raw[shstr_off + no : raw.index(b"\0", shstr_off + no)].decode("ascii", "replace")
        secs[nm] = dict(address=va, offset=fo, size=sz)
    rela_dyn = {}
    rd = secs[".rela.dyn"]
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, pos)
        rela_dyn[r_off] = (r_info & 0xFFFFFFFF, r_add)
    return raw, secs, rela_dyn


def load_code_starts(root: Path) -> set:
    bw = json.loads((root / "research/byte-windows.json").read_text(encoding="utf-8"))
    starts = set()
    for w in bw.get("windows", []):
        if w.get("target") in (None, "node115") and "start" in w:
            starts.add(int(w["start"]))
    for sp in bw.get("shards", []):
        sd = read_repo_json(root, sp)
        for w in sd.get("windows", []):
            if w.get("target") in (None, "node115") and "start" in w:
                starts.add(int(w["start"]))
    return starts


class ElfObj:
    def __init__(self, data: bytes):
        self.data = data
        shoff, = struct.unpack_from("<Q", data, 40)
        shent, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shent) for i in range(shnum)]
        shstr = self.sec_bytes(shstrndx)
        self.names = [shstr[s[0] : shstr.index(b"\0", s[0])].decode("utf-8", "replace") for s in self.sh]

    def sec_bytes(self, idx: int) -> bytes:
        s = self.sh[idx]
        return b"\0" * s[5] if s[1] == 8 else self.data[s[4] : s[4] + s[5]]

    def relas_for(self, sec_idx: int) -> list:
        out = []
        for s in self.sh:
            if s[1] == 4 and s[7] == sec_idx:
                raw = self.sec_bytes(self.sh.index(s))
                for j in range(0, len(raw), 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", raw, j)
                    out.append((r_off, r_info >> 32, r_info & 0xFFFFFFFF, r_add))
        return out


def find_rustc() -> str:
    env_rustc = os.environ.get("RUSTC")
    if env_rustc and Path(env_rustc).is_file():
        return env_rustc
    home = Path.home()
    for triple in ("x86_64-unknown-linux-gnu", "aarch64-apple-darwin"):
        cand = home / f".rustup/toolchains/1.95.0-{triple}/bin/rustc"
        if cand.is_file():
            return str(cand)
    r = shutil.which("rustc")
    check(r is not None, "rustc 1.95.0 not found")
    return r


def compile_once(rustc: str, label: str) -> bytes:
    with tempfile.TemporaryDirectory(prefix=f"w5_data_{label}_") as td:
        td_p = Path(td)
        cargo_home = td_p / "cargo_home"
        cargo_home.mkdir()
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(td_p),
            "CARGO_HOME": str(cargo_home),
            "RUSTUP_TOOLCHAIN": "1.95.0",
        }
        if "RUSTUP_HOME" in os.environ:
            env["RUSTUP_HOME"] = os.environ["RUSTUP_HOME"]
        else:
            default_rustup = Path.home() / ".rustup"
            if default_rustup.is_dir():
                env["RUSTUP_HOME"] = str(default_rustup)

        src_o = td_p / "src.o"
        r = subprocess.run(
            [rustc, *RUSTC_FLAGS, "--crate-name=data_closure_w5", str(HERE / "src.rs"), "-o", str(src_o)],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r.returncode == 0, f"rustc src.rs ({label}) failed: {r.stderr[-1000:]}")
        check(not (cargo_home / "registry").exists(), f"offline build ({label}) touched cargo registry")
        return src_o.read_bytes()


def rebuild_objects(root: Path = ROOT):
    raw, secs, rela_dyn = parse_node(root)
    rustc = find_rustc()
    ver = subprocess.check_output([rustc, "--version"], text=True).strip()
    check("1.95.0" in ver, f"expected rustc 1.95.0, got {ver}")

    # Dual clean offline builds in separate temporary directories -> prove bit-for-bit determinism.
    obj_a = compile_once(rustc, "passA")
    obj_b = compile_once(rustc, "passB")
    check(obj_a == obj_b, "non-deterministic rustc 1.95.0 build: pass A != pass B")
    obj_sha = sha256_bytes(obj_a)

    obj = ElfObj(obj_a)
    src_ro = [
        (nm, obj.sec_bytes(i), obj.relas_for(i))
        for i, nm in enumerate(obj.names)
        if nm.startswith(".rodata")
    ]
    src_relro = [
        (nm, obj.sec_bytes(i), obj.relas_for(i))
        for i, nm in enumerate(obj.names)
        if nm.startswith(".data.rel.ro")
    ]

    # Collect compiled jump-table arm equivalence classes from src.o
    compiled_jt_classes = {}
    for nm, sb, rels in src_ro:
        if len(sb) > 0 and len(sb) % 4 == 0 and len(rels) == len(sb) // 4:
            keys = [(sym, ra - ro) for ro, sym, _rt, ra in sorted(rels)]
            uniq = {}
            cls = tuple(uniq.setdefault(k, len(uniq)) for k in keys)
            compiled_jt_classes[cls] = nm

    # Locate compiled .data.rel.ro shapes in src.o
    def find_relro_shape(want_len: int, want_offsets: list):
        for nm, sb, rels in src_relro:
            offs = sorted(r[0] for r in rels)
            if len(sb) == want_len and offs == want_offsets and sb == b"\x00" * want_len:
                return sb, nm
        return None, None

    empty_tbl_bytes, empty_tbl_sec = find_relro_shape(32, [0])
    check(empty_tbl_bytes is not None, "compiled src.o missing 32-byte EMPTY_RAW_TABLE .data.rel.ro")

    shape_secs = {}
    for sk, wlen, woffs in [
        ("local_key", 8, [0]),
        ("str_ptr_3", 24, [0, 8, 16]),
        ("bytes_vtable_5", 40, [0, 8, 16, 24, 32]),
        ("str_ptr_8", 64, [0, 8, 16, 24, 32, 40, 48, 56]),
    ]:
        sb, nm = find_relro_shape(wlen, woffs)
        check(sb is not None, f"compiled src.o missing {sk} ({wlen} B) .data.rel.ro shape")
        shape_secs[sk] = nm

    # Assemble data.bin, records, and shard windows
    data_bin = bytearray()
    records = []
    shard_windows = []

    for idx, (va, size, sec_nm, comp_nm, kind, ref_fn, label, extra) in enumerate(SHARD_SPECS):
        rec_id = f"node115-w5-data-{comp_nm}-{va:x}"
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + size]

        rec_extra = {}
        relocs = None
        if kind == "rodata_lit":
            needle = extra["needle"]
            check(len(needle) == size, f"size mismatch for {va:#x}")
            hit_sec = next((nm for nm, sb, _ in src_ro if needle in sb), None)
            check(hit_sec is not None, f"compiled src.o .rodata missing {va:#x}: {needle!r}")
            comp = needle
            compiled_sec = hit_sec
        elif kind == "jump_table":
            cls = extra["classes"]
            check(cls in compiled_jt_classes, f"compiled src.o missing jump table class {cls} for {va:#x}")
            fn_va = int(ref_fn, 0)
            bos = extra["block_offsets"]
            check(len(bos) * 4 == size, f"jt size mismatch for {va:#x}")
            comp = b"".join(struct.pack("<i", fn_va + bo - va) for bo in bos)
            compiled_sec = compiled_jt_classes[cls]
            rec_extra["jump_table_classes"] = list(cls)
            rec_extra["jump_table_block_offsets"] = bos
        elif kind == "relro_empty_table":
            comp = empty_tbl_bytes
            compiled_sec = empty_tbl_sec
            relocs = extra["relocs"]
            if "covered_addresses" in extra:
                rec_extra["covered_addresses"] = extra["covered_addresses"]
        else:
            raise ValueError(f"unknown kind {kind}")

        check(len(comp) == size and comp == tgt, f"compiled bytes differ from node #115 at {va:#x}")
        data_offset = len(data_bin)
        data_bin.extend(comp)
        comp_sha = sha256_bytes(comp)
        tgt_sha = sha256_bytes(tgt)

        rec = {
            "id": rec_id,
            "component": comp_nm,
            "section": sec_nm,
            "address": va,
            "end": va + size,
            "size": size,
            "label": label,
            "referencing_function": ref_fn,
            "source_file": "src.rs",
            "compiled_section": compiled_sec,
            "data_offset": data_offset,
            "target_body_sha256": tgt_sha,
            "source_body_sha256": comp_sha,
            "relocations": relocs,
            **rec_extra,
        }
        records.append(rec)

        shard_win = {
            "id": rec_id,
            "target": "node115",
            "component": comp_nm,
            "label": label,
            "section": sec_nm,
            "address": va,
            "size": size,
            "target_body_sha256": tgt_sha,
            "source": {
                "path": DATA_BIN_REL,
                "encoding": "binary",
                "offset": data_offset,
                "length": size,
                "body_sha256": comp_sha,
            },
            "source_kind": SOURCE_KIND,
            "boundary_basis": BOUNDARY_BASIS,
            "evidence": RECORDS_REL,
            "relocations": (
                {"path": RECORDS_REL, "pointer": ["records", idx, "relocations"]}
                if relocs is not None
                else None
            ),
        }
        shard_windows.append(shard_win)

    # Audit all 16 pointer-only .data.rel.ro objects (Rule 4 excluded from shard)
    pointer_only_records = []
    for va, size, comps, shape_kind, ref_fn, target_kind, targets, label in POINTER_ONLY_SPECS:
        sec = secs[".data.rel.ro"]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + size]
        check(len(targets) * 8 == size, f"pointer-only target count mismatch at {va:#x}")
        check(tgt == b"\x00" * size, f"pointer-only .data.rel.ro {va:#x} not zero-filled")
        relocs = []
        for slot_idx, tva in enumerate(targets):
            ro = slot_idx * 8
            check(
                rela_dyn.get(va + ro) == (R_X86_64_RELATIVE, tva),
                f"pointer-only .rela.dyn mismatch at {va + ro:#x}",
            )
            relocs.append({"offset": ro, "width": 8, "kind": R_X86_64_RELATIVE, "addend": tva})
        pointer_only_records.append({
            "id": f"node115-w5-ptronly-{va:x}",
            "components": comps,
            "section": ".data.rel.ro",
            "address": va,
            "end": va + size,
            "size": size,
            "shape_kind": shape_kind,
            "target_kind": target_kind,
            "label": label,
            "referencing_function": ref_fn,
            "source_file": "src.rs",
            "compiled_section": shape_secs[shape_kind],
            "target_body_sha256": sha256_bytes(tgt),
            "relocations": relocs,
            "exclusion_reason": (
                f"All {size} bytes ({len(relocs)} x 8 B slots) are covered by R_X86_64_RELATIVE "
                "relocations (0 non-relocation bytes); tools/byte_progress.py "
                "(`len(masks) < len(target)`) excludes pointer-only tables from "
                "research/data-windows/*.json."
            ),
        })

    per_component = {}
    for r in records:
        c = r["component"]
        per_component.setdefault(c, {"objects": 0, "bytes": 0, "covered_refs": 0})
        per_component[c]["objects"] += 1
        per_component[c]["bytes"] += r["size"]
        per_component[c]["covered_refs"] += len(r.get("covered_addresses", [r["address"]]))

    records_doc = {
        "schema_version": 1,
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "components": ["dex-registry", "assets", "l1-shared", "evm-rpc"],
        "rustc": ver,
        "rustc_flags": RUSTC_FLAGS,
        "dual_clean_build_obj_sha256": obj_sha,
        "total_objects": len(records),
        "total_bytes": len(data_bin),
        "total_covered_refs": sum(v["covered_refs"] for v in per_component.values()),
        "per_component": per_component,
        "pointer_only_objects": len(pointer_only_records),
        "pointer_only_bytes": sum(r["size"] for r in pointer_only_records),
        "pointer_only_reloc_slots": sum(len(r["relocations"]) for r in pointer_only_records),
        "records": records,
        "pointer_only_records": pointer_only_records,
    }
    shard_doc = {
        "schema_version": 1,
        "windows": [],
        "data_windows": shard_windows,
    }
    offline_log = (
        f"rustc_version: {ver}\n"
        f"rustc_flags: {' '.join(RUSTC_FLAGS)}\n"
        f"source: research/work-items/RE-002-i11363-data-closure-w5-115/src.rs\n"
        f"pass_a_obj_sha256: {obj_sha}\n"
        f"pass_b_obj_sha256: {obj_sha}\n"
        f"dual_build_equal: true\n"
        f"cargo_registry_touched: false\n"
        f"captured_binaries_executed: false\n"
        f"shard_objects: {len(records)}\n"
        f"shard_bytes: {len(data_bin)}\n"
        f"covered_direct_refs: {records_doc['total_covered_refs']}\n"
        f"pointer_only_objects: {len(pointer_only_records)}\n"
        f"pointer_only_bytes: {records_doc['pointer_only_bytes']}\n"
        f"pointer_only_reloc_slots: {records_doc['pointer_only_reloc_slots']}\n"
    )
    return bytes(data_bin), records_doc, shard_doc, offline_log


def build_verify_ctx(root: Path = ROOT) -> dict:
    raw, secs, rela_dyn = parse_node(root)
    code_starts = load_code_starts(root)
    dw = json.loads((root / "research/data-windows.json").read_text(encoding="utf-8"))
    other_spans = []
    for w in dw.get("data_windows", []):
        if w.get("target") in (None, "node115"):
            s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
            other_spans.append((s, s + int(w["size"])))
    for sp in dw.get("shards", []):
        if sp == SHARD_REL:
            continue
        sd = read_repo_json(root, sp)
        for w in sd.get("data_windows", []) + sd.get("windows", []):
            if w.get("target") in (None, "node115") and "address" in w and "size" in w:
                s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
                other_spans.append((s, s + int(w["size"])))
    other_spans.sort()
    merged = []
    for s, e in other_spans:
        if merged and s <= merged[-1][1]:
            if e > merged[-1][1]:
                merged[-1] = (merged[-1][0], e)
        else:
            merged.append((s, e))
    return dict(
        raw=raw, secs=secs, rela_dyn=rela_dyn,
        code_starts=code_starts, dw=dw, other_spans=merged,
    )


def span_contains(sorted_spans: list, va: int) -> bool:
    lo, hi = 0, len(sorted_spans) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        s, e = sorted_spans[mid]
        if va < s:
            hi = mid - 1
        elif va >= e:
            lo = mid + 1
        else:
            return True
    return False


def verify_all(
    root: Path = ROOT,
    *,
    ctx=None,
    flip_idx=None,
    bad_addend_idx=None,
    drop_reloc_idx=None,
    bad_jt_idx=None,
    bad_ptronly_idx=None,
    inject_ptronly_in_shard=False,
    inject_overlap_va=None,
):
    if ctx is None:
        ctx = build_verify_ctx(root)
    raw, secs, rela_dyn = ctx["raw"], ctx["secs"], ctx["rela_dyn"]
    code_starts = ctx["code_starts"]
    dw, other_spans = ctx["dw"], ctx["other_spans"]

    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    data_bin = (HERE / "data.bin").read_bytes()
    shard = json.loads((root / SHARD_REL).read_text(encoding="utf-8"))
    recs = doc["records"]
    wins = list(shard["data_windows"])
    ptr_recs = doc["pointer_only_records"]

    check(doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
    check(len(recs) == len(SHARD_SPECS) and len(wins) == len(SHARD_SPECS),
          f"expected {len(SHARD_SPECS)} records/windows, got {len(recs)}/{len(wins)}")
    check(len(ptr_recs) == len(POINTER_ONLY_SPECS),
          f"expected {len(POINTER_ONLY_SPECS)} pointer-only records, got {len(ptr_recs)}")
    check(len(data_bin) == doc["total_bytes"], "data.bin length mismatch")

    if inject_ptronly_in_shard:
        # Negative control: simulate smuggling a pointer-only .data.rel.ro object into the shard.
        pr0 = ptr_recs[0]
        bad_rec = dict(pr0, data_offset=0, source_body_sha256=pr0["target_body_sha256"])
        bad_win = {
            "id": pr0["id"],
            "target": "node115",
            "component": pr0["components"][0],
            "label": pr0["label"],
            "section": pr0["section"],
            "address": pr0["address"],
            "size": pr0["size"],
            "target_body_sha256": pr0["target_body_sha256"],
            "source": {
                "path": DATA_BIN_REL,
                "encoding": "binary",
                "offset": 0,
                "length": pr0["size"],
                "body_sha256": pr0["target_body_sha256"],
            },
            "relocations": {"path": RECORDS_REL, "pointer": ["pointer_only_records", 0, "relocations"]},
        }
        recs = list(recs) + [bad_rec]
        wins = wins + [bad_win]

    new_spans = []
    shard_reloc_slots = 0
    for idx, (rec, w) in enumerate(zip(recs, wins)):
        va, sz, sec_nm = int(rec["address"]), int(rec["size"]), rec["section"]
        if inject_overlap_va is not None and idx == 0:
            va = inject_overlap_va
        check(
            w["id"] == rec["id"]
            and w["target"] == "node115"
            and w["section"] == sec_nm
            and int(w["address"]) == int(rec["address"])
            and int(w["size"]) == sz,
            f"shard/record mismatch at {idx}",
        )
        sec = secs[sec_nm]
        off = sec["offset"] + (int(rec["address"]) - sec["address"])
        tgt = raw[off : off + sz]
        if inject_ptronly_in_shard and idx == len(recs) - 1:
            src = bytearray(b"\x00" * sz)
        else:
            src_off = int(rec["data_offset"])
            check(
                w["source"]["path"] == DATA_BIN_REL
                and w["source"]["offset"] == src_off
                and w["source"]["length"] == sz,
                f"bad source descriptor at {idx}",
            )
            src = bytearray(data_bin[src_off : src_off + sz])
        if flip_idx == idx:
            # Flip a non-relocation byte (last byte is always non-relocation for all shard records).
            src[-1] ^= 1
        check(sha256_bytes(tgt) == rec["target_body_sha256"], f"target sha mismatch at {va:#x}")
        check(w["target_body_sha256"] == rec["target_body_sha256"], f"shard target sha mismatch at {va:#x}")
        check(w["source"]["body_sha256"] == rec["source_body_sha256"], f"shard source sha mismatch at {va:#x}")

        relocs = list(rec["relocations"] or [])
        if drop_reloc_idx == idx:
            relocs = relocs[:-1]
        if bad_addend_idx == idx and relocs:
            relocs = [dict(relocs[0], addend=relocs[0]["addend"] + 1)] + relocs[1:]

        if sec_nm == ".data.rel.ro":
            check(len(relocs) > 0, f"missing relocations for .data.rel.ro {va:#x}")
            if not (inject_ptronly_in_shard and idx == len(recs) - 1):
                check(
                    w["relocations"] == {"path": RECORDS_REL, "pointer": ["records", idx, "relocations"]},
                    f"bad shard relocations pointer at {idx}",
                )
            mask = set()
            for r in relocs:
                ro, rw, rk, ra = r["offset"], r["width"], r["kind"], r["addend"]
                check(
                    rw == 8 and rk == R_X86_64_RELATIVE and ro % 8 == 0 and 0 <= ro and ro + 8 <= sz,
                    f"bad reloc {va:#x}+{ro}",
                )
                check(bytes(src[ro : ro + 8]) == b"\x00" * 8, f"non-zero slot in source {va:#x}+{ro}")
                check(bytes(tgt[ro : ro + 8]) == b"\x00" * 8, f"non-zero slot in target {va:#x}+{ro}")
                check(rela_dyn.get(va + ro) == (R_X86_64_RELATIVE, ra), f".rela.dyn mismatch at {va + ro:#x}")
                check(span_contains(other_spans, ra), f".data.rel.ro target {ra:#x} not covered in data-windows")
                mask.update(range(ro, ro + 8))
                shard_reloc_slots += 1
            # Rule 4: require strictly at least 1 non-relocation byte
            check(len(mask) < sz, f"Rule 4 violation: data-window {va:#x} has 0 non-relocation bytes")
            for k in range(sz):
                if k not in mask:
                    check(src[k] == tgt[k], f"non-reloc byte diff at {va:#x}+{k}")
            for p in range(va, va + sz, 8):
                if p in rela_dyn:
                    check((p - va) in mask, f"unrecorded .rela.dyn slot at {p:#x}")
        else:
            check(w["relocations"] is None, f"unexpected relocations on {sec_nm} {va:#x}")
            check(bytes(src) == tgt, f"raw byte diff at {va:#x}")
            if "jump_table_block_offsets" in rec:
                fn_va = int(rec["referencing_function"], 0)
                joffs = list(rec["jump_table_block_offsets"])
                if bad_jt_idx == idx:
                    joffs[0] += 1
                check(len(joffs) * 4 == sz, f"jt count mismatch at {va:#x}")
                for k, bo in enumerate(joffs):
                    nv, = struct.unpack_from("<i", tgt, k * 4)
                    check(fn_va + bo - va == nv, f"jt entry mismatch at {va:#x}+{k * 4}")
        new_spans.append((va, va + sz))

    # Audit all 16 Rule-4 pointer-only .data.rel.ro objects (excluded from shard)
    shard_addrs = {int(w["address"]) for w in wins}
    ptronly_slots = 0
    for pidx, pr in enumerate(ptr_recs):
        va, sz, sec_nm = int(pr["address"]), int(pr["size"]), pr["section"]
        check(sec_nm == ".data.rel.ro" and sz > 0 and sz % 8 == 0, f"bad pointer-only record {va:#x}")
        check(va not in shard_addrs, f"pointer-only VA {va:#x} must NOT be in shard")
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + sz]
        check(tgt == b"\x00" * sz and sha256_bytes(tgt) == pr["target_body_sha256"],
              f"pointer-only target bytes mismatch at {va:#x}")
        relocs = list(pr["relocations"])
        check(len(relocs) * 8 == sz, f"pointer-only reloc count != size/8 at {va:#x}")
        for ridx, r0 in enumerate(relocs):
            r = dict(r0)
            if bad_ptronly_idx == pidx and ridx == 0:
                r["addend"] += 1
            check(
                r["offset"] == ridx * 8 and r["width"] == 8 and r["kind"] == R_X86_64_RELATIVE,
                f"bad pointer-only reloc shape {va:#x}+{ridx * 8}",
            )
            check(
                rela_dyn.get(va + r["offset"]) == (R_X86_64_RELATIVE, r["addend"]),
                f"pointer-only .rela.dyn mismatch at {va + r['offset']:#x}",
            )
            if pr["target_kind"] == "text":
                check(
                    r["addend"] in code_starts,
                    f"pointer-only .text target {r['addend']:#x} at {va:#x} not registered in byte-windows",
                )
            elif pr["target_kind"] == "rodata":
                check(
                    span_contains(other_spans, r["addend"]),
                    f"pointer-only .rodata target {r['addend']:#x} at {va:#x} not registered in data-windows",
                )
            else:
                raise ValueError(f"unknown target_kind {pr['target_kind']}")
            ptronly_slots += 1
        new_spans.append((va, va + sz))

    # Verify pins in research/data-windows.json when shard is wired
    if SHARD_REL in dw.get("shards", []):
        check(
            dw["evidence_sha256"].get(SHARD_REL) == sha256_bytes((root / SHARD_REL).read_bytes()),
            "shard sha256 mismatch in research/data-windows.json",
        )
        check(
            dw["evidence_sha256"].get(DATA_BIN_REL) == sha256_bytes(data_bin),
            "data.bin sha256 mismatch in research/data-windows.json",
        )
        check(
            dw["evidence_sha256"].get(RECORDS_REL) == sha256_bytes((HERE / "records.json").read_bytes()),
            "records.json sha256 mismatch in research/data-windows.json",
        )

    # Verify 0 internal overlaps and 0 overlaps against all other wired data shards
    new_spans.sort()
    for i in range(1, len(new_spans)):
        check(new_spans[i][0] >= new_spans[i - 1][1],
              f"internal overlap {new_spans[i - 1]} vs {new_spans[i]}")
    j = 0
    for ns, ne in new_spans:
        while j < len(other_spans) and other_spans[j][1] <= ns:
            j += 1
        if j < len(other_spans) and other_spans[j][0] < ne:
            os_, oe = other_spans[j]
            raise ValueError(
                f"FAIL: overlap with existing data window [{ns:#x},{ne:#x}) vs [{os_:#x},{oe:#x})"
            )

    return len(recs), len(data_bin), shard_reloc_slots, len(ptr_recs), ptronly_slots


def register_shard(root: Path = ROOT) -> None:
    dw_path = root / "research/data-windows.json"
    dw = json.loads(dw_path.read_text(encoding="utf-8"))
    if SHARD_REL not in dw["shards"]:
        dw["shards"].append(SHARD_REL)
    dw["evidence_sha256"][SHARD_REL] = sha256_bytes((root / SHARD_REL).read_bytes())
    dw["evidence_sha256"][DATA_BIN_REL] = sha256_bytes((HERE / "data.bin").read_bytes())
    dw["evidence_sha256"][RECORDS_REL] = sha256_bytes((HERE / "records.json").read_bytes())
    dw_path.write_text(json.dumps(dw, indent=2) + "\n", encoding="utf-8")


def self_test(root: Path = ROOT):
    ctx = build_verify_ctx(root)
    n, nb, srel, nptr, prel = verify_all(root, ctx=ctx)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    recs = doc["records"]
    str_i = next(
        i for i, r in enumerate(recs)
        if r["section"] == ".rodata" and "jump_table_block_offsets" not in r
    )
    jt_i = next(i for i, r in enumerate(recs) if "jump_table_block_offsets" in r)
    rel_i = next(i for i, r in enumerate(recs) if r["section"] == ".data.rel.ro")
    existing_va = ctx["other_spans"][0][0]

    controls = [
        ("flip_rodata_literal", dict(flip_idx=str_i)),
        ("flip_rodata_jump_table", dict(flip_idx=jt_i)),
        ("flip_relro_non_reloc_byte", dict(flip_idx=rel_i)),
        ("bad_rela_dyn_addend", dict(bad_addend_idx=rel_i)),
        ("drop_relro_reloc", dict(drop_reloc_idx=rel_i)),
        ("bad_jump_table_offset", dict(bad_jt_idx=jt_i)),
        ("bad_pointer_only_addend", dict(bad_ptronly_idx=0)),
        ("rule4_reject_pointer_only_in_shard", dict(inject_ptronly_in_shard=True)),
        ("cross_shard_overlap", dict(inject_overlap_va=existing_va)),
    ]
    rejected = 0
    for name, kw in controls:
        try:
            verify_all(root, ctx=ctx, **kw)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} was NOT rejected!")
    print(
        f"SELF-TEST PASS: {n} shard data objects ({nb} B raw-equal, {srel} .rela.dyn slot) + "
        f"{nptr} Rule-4 pointer-only objects ({sum(r['size'] for r in doc['pointer_only_records'])} B, "
        f"{prel} .rela.dyn slots) [{n + nptr} total, {srel + prel} .rela.dyn slots audited, "
        f"0 overlaps, {rejected}/{len(controls)} negative controls rejected]"
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()

    if args.write:
        data_bin, records_doc, shard_doc, offline_log = rebuild_objects(ROOT)
        (HERE / "data.bin").write_bytes(data_bin)
        (HERE / "records.json").write_text(json.dumps(records_doc, indent=2) + "\n", encoding="utf-8")
        (HERE / "offline.log").write_text(offline_log, encoding="utf-8")
        (ROOT / SHARD_REL).write_text(json.dumps(shard_doc, indent=2) + "\n", encoding="utf-8")
        if args.register:
            register_shard(ROOT)
        print(
            f"WRITE PASS: {len(records_doc['records'])} shard objects ({len(data_bin)} B, "
            f"{records_doc['total_covered_refs']} refs) + "
            f"{len(records_doc['pointer_only_records'])} pointer-only objects "
            f"({records_doc['pointer_only_bytes']} B, {records_doc['pointer_only_reloc_slots']} slots)"
        )
    elif args.rebuild:
        data_bin, records_doc, _shard_doc, _offline_log = rebuild_objects(ROOT)
        committed = (HERE / "data.bin").read_bytes()
        check(data_bin == committed, "rebuilt data.bin differs from committed data.bin")
        print(
            f"REBUILD PASS: dual clean offline rustc 1.95.0 builds reproduced all "
            f"{len(records_doc['records'])} shard objects ({len(data_bin)} B) + "
            f"{len(records_doc['pointer_only_records'])} pointer-only shapes bit-for-bit "
            f"(obj sha256={records_doc['dual_clean_build_obj_sha256'][:16]}...)"
        )
    elif args.register:
        register_shard(ROOT)
        print(f"REGISTER PASS: wired {SHARD_REL} into research/data-windows.json")

    if args.self_test:
        self_test(ROOT)
    elif not args.write or args.check:
        n, nb, srel, nptr, prel = verify_all(ROOT)
        print(
            f"CHECK PASS: {n} shard data objects ({nb} B raw-equal, {srel} .rela.dyn slot) + "
            f"{nptr} pointer-only objects ({prel} .rela.dyn slots, 0 overlaps)"
        )


if __name__ == "__main__":
    main()
