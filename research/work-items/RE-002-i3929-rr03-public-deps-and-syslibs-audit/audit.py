"""Binary-grounded RR-03 audit of all 131 #115 z_vendor crates, 7 DT_NEEDED system libraries,
508 imported dynamic symbols, 11 statically linked native C/C++/asm libraries, and license closure.

audit.py                          verify stored audit.json against live #115 binary, vendor inventory, lockfiles, and registry
audit.py --write [--hl-node-bin P] regenerate audit.json from live inputs (and optional rebuilt hl-node ELF)
audit.py --self-test              verify stored audit.json and run 10 negative corruption controls
"""
import bisect
from collections import Counter, defaultdict
import copy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry, require  # noqa: E402

NODE_PATH = ROOT / "artifacts/node/115/hl-node"
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INV_PATH = ROOT / "research/work-items/RE-002-node115-vendor-inventory/inventory.json"
HL_LOCK = ROOT / "src/hl-node/Cargo.lock"
AUDIT_PATH = HERE / "audit.json"

UBUNTU2404_SYSLIB_PROVENANCE = {
    "libstdc++.so.6": {
        "ubuntu2404_package": "libstdc++6:amd64",
        "ubuntu2404_version_observed": "14.2.0-4ubuntu2~24.04.1",
        "system_license": "GPL-3.0-or-later WITH GCC-exception-3.1",
        "hl_node_link_provider": "librocksdb-sys (via node115-rocksdb-checkpoint -> rocksdb 0.21.0)",
        "compiled_by_toolchain": "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
    },
    "libssl.so.3": {
        "ubuntu2404_package": "libssl3t64:amd64",
        "ubuntu2404_version_observed": "3.0.13-0ubuntu3.11",
        "system_license": "Apache-2.0",
        "hl_node_link_provider": "openssl-sys 0.9.109 (via native-tls 0.2.12 + tokio-native-tls 0.3.1 -> tls_client)",
        "compiled_by_toolchain": "OpenSSL 3.0.13 system shared library (pkg-config openssl)",
    },
    "libcrypto.so.3": {
        "ubuntu2404_package": "libssl3t64:amd64",
        "ubuntu2404_version_observed": "3.0.13-0ubuntu3.11",
        "system_license": "Apache-2.0",
        "hl_node_link_provider": "openssl-sys 0.9.109 (via native-tls 0.2.12 + tokio-native-tls 0.3.1 -> tls_client)",
        "compiled_by_toolchain": "OpenSSL 3.0.13 system shared library (pkg-config openssl)",
    },
    "libgcc_s.so.1": {
        "ubuntu2404_package": "libgcc-s1:amd64",
        "ubuntu2404_version_observed": "14.2.0-4ubuntu2~24.04.1",
        "system_license": "GPL-3.0-or-later WITH GCC-exception-3.1",
        "hl_node_link_provider": "rustc 1.95.0 x86_64-unknown-linux-gnu std unwind runtime",
        "compiled_by_toolchain": "GCC unwind runtime (GCC_3.0..GCC_4.2.0)",
    },
    "libm.so.6": {
        "ubuntu2404_package": "libc6:amd64",
        "ubuntu2404_version_observed": "2.39-0ubuntu8.8",
        "system_license": "LGPL-2.1-or-later",
        "hl_node_link_provider": "librocksdb-sys (via node115-rocksdb-checkpoint) + rustc std math",
        "compiled_by_toolchain": "GNU C Library 2.39 math runtime (GLIBC_2.2.5, GLIBC_2.29)",
    },
    "libc.so.6": {
        "ubuntu2404_package": "libc6:amd64",
        "ubuntu2404_version_observed": "2.39-0ubuntu8.8",
        "system_license": "LGPL-2.1-or-later",
        "hl_node_link_provider": "rustc 1.95.0 x86_64-unknown-linux-gnu std + libc 0.2.191",
        "compiled_by_toolchain": "GNU C Library 2.39 (GLIBC_2.2.5..GLIBC_2.39)",
    },
    "ld-linux-x86-64.so.2": {
        "ubuntu2404_package": "libc6:amd64",
        "ubuntu2404_version_observed": "2.39-0ubuntu8.8",
        "system_license": "LGPL-2.1-or-later",
        "hl_node_link_provider": "ELF64 PT_INTERP (/lib64/ld-linux-x86-64.so.2) + TLS __tls_get_addr",
        "compiled_by_toolchain": "GNU C Library 2.39 dynamic linker (GLIBC_2.3)",
    },
}

PERMISSIVE_NATIVE_LICENSES = frozenset({
    "MIT",
    "Apache-2.0",
    "MIT OR Apache-2.0",
    "MIT/Apache-2.0",
    "CC0-1.0",
    "MIT/Apache-2.0/BSD-3-Clause",
    "CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception",
    "Apache-2.0 OR GPL-2.0-only",
    "BSD-3-Clause OR GPL-2.0-only",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "Zlib",
    "bzip2-1.0.6",
})

STATIC_NATIVE_LIBRARIES_SPEC = [
    {
        "crate": "librocksdb-sys",
        "upstream_library": "RocksDB 8.1.1 + bundled Snappy",
        "language": "C++17",
        "node115_version": "0.11.0+8.1.1",
        "node115_version_status": "exact",
        "node115_features": ["snappy", "lz4", "zstd", "zlib", "bzip2"],
        "compiler_stamp": "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
        "crate_license": "MIT/Apache-2.0/BSD-3-Clause",
        "upstream_c_license": "Apache-2.0 OR GPL-2.0-only",
        "evidence_packets": [
            "research/work-items/RE-002-node115-vendor-census",
            "research/work-items/RE-002-node115-native-libs-wave2-census",
            "research/work-items/RE-002-node115-native-libs-wave3-tls-census",
            "research/work-items/RE-002-i3929-native-source-licenses",
        ],
        "notes": "rocksdb_build_git_tag:v8.1.1 in .rodata; 770 compiled C/C++ files audited (0 GPL-only); dynamically links libstdc++.so.6 (20/20 VERNEED tags, 165/165 symbols) and libm.so.6 (5/5 symbols).",
    },
    {
        "crate": "tikv-jemalloc-sys",
        "upstream_library": "jemalloc 5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7",
        "language": "C",
        "node115_version": "0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7",
        "node115_version_status": "exact",
        "node115_features": ["stats", "profiling", "background_threads_runtime_support"],
        "compiler_stamp": "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
        "crate_license": "MIT OR Apache-2.0",
        "upstream_c_license": "BSD-2-Clause",
        "evidence_packets": [
            "research/work-items/RE-002-node115-native-libs-wave2-census",
            "research/work-items/RE-002-node115-native-libs-wave3-tls-census",
            "research/work-items/RE-002-i3929-native-source-licenses",
        ],
        "notes": "Version string 5.3.0-1-ge13ca99... at .rodata 0x95e058; 176 compiled C files audited (jemalloc/COPYING BSD-2-Clause); vendored in src/node115-risk-spot-keyed-refresh/vendor/ (not yet global allocator in hl-node).",
    },
    {
        "crate": "zstd-sys",
        "upstream_library": "Zstandard 1.5.6",
        "language": "C + x86-64 asm",
        "node115_version": "2.0.13+zstd.1.5.6",
        "node115_version_status": "exact",
        "node115_features": ["legacy", "zdict_builder"],
        "compiler_stamp": "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
        "crate_license": "MIT/Apache-2.0",
        "upstream_c_license": "BSD-3-Clause OR GPL-2.0-only",
        "evidence_packets": [
            "research/work-items/RE-002-node115-native-libs-wave2-census",
            "research/work-items/RE-002-node115-zstd-source-link",
            "research/work-items/RE-002-i3929-native-source-licenses",
        ],
        "notes": "ZSTD_compressBlock_doubleFast (16,821 B) and huf_decompress_amd64.S match zstd 1.5.6; hl-node currently links vendored zstd-sys 2.2.0+zstd.1.6.0 (86 compiled files audited, 0 GPL-only).",
    },
    {
        "crate": "lz4-sys",
        "upstream_library": "LZ4 1.9.4",
        "language": "C",
        "node115_version": "1.9.4",
        "node115_version_status": "exact",
        "node115_features": [],
        "compiler_stamp": "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
        "crate_license": "MIT",
        "upstream_c_license": "BSD-2-Clause",
        "evidence_packets": [
            "research/work-items/RE-002-node115-native-libs-wave2-census",
            "research/work-items/RE-002-node115-lz4-source-link",
            "research/work-items/RE-002-i3929-native-source-licenses",
        ],
        "notes": "LZ4HC_compress_generic_dictCtx (26,856 B) matches lz4-sys 1.9.4; hl-node currently links vendored lz4-sys 1.11.1+lz4-1.10.0 (8 compiled library files BSD-2-Clause; 25 uncompiled CLI/test GPL files disclosed).",
    },
    {
        "crate": "libz-sys",
        "upstream_library": "zlib 1.3.1",
        "language": "C",
        "node115_version": "1.1.22..1.1.31 (ZLIB_VERSION 1.3.1)",
        "node115_version_status": "range",
        "node115_features": ["static"],
        "compiler_stamp": "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
        "crate_license": "MIT OR Apache-2.0",
        "upstream_c_license": "Zlib",
        "evidence_packets": [
            "research/work-items/RE-002-node115-vendor-census",
            "research/work-items/RE-002-node115-zlib-source-link",
            "research/work-items/RE-002-i3929-native-source-licenses",
        ],
        "notes": "#115 embeds ZLIB_VERSION 1.3.1 in .rodata; hl-node currently links vendored libz-sys 1.1.33 (26 compiled C files audited, Zlib license).",
    },
    {
        "crate": "bzip2-sys",
        "upstream_library": "bzip2 1.0.8",
        "language": "C",
        "node115_version": "0.1.8+1.0.8..0.1.12+1.0.8",
        "node115_version_status": "range_indistinguishable_on_linux_x86_64",
        "node115_features": ["static"],
        "compiler_stamp": "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
        "crate_license": "MIT OR Apache-2.0",
        "upstream_c_license": "bzip2-1.0.6",
        "evidence_packets": [
            "research/work-items/RE-002-node115-bzip2-block-decoder-link",
            "research/work-items/RE-002-i11387-crate-version-table",
            "research/work-items/RE-002-i3929-native-source-licenses",
        ],
        "notes": "17,677 B raw-equal BZ2_decompress at 0x6318940..0x631ce4d proves bzip2 1.0.8; 9 compiled C files audited (bzip2 BSD-style license).",
    },
    {
        "crate": "secp256k1-sys",
        "upstream_library": "libsecp256k1 (0.10.0 + 0.11.0 dual-linked)",
        "language": "C",
        "node115_version": "0.10.0 and 0.11.0",
        "node115_version_status": "exact",
        "node115_features": ["recovery"],
        "compiler_stamp": "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
        "crate_license": "CC0-1.0",
        "upstream_c_license": "MIT",
        "evidence_packets": [
            "research/work-items/RE-002-node115-vendor-census",
            "research/work-items/RE-002-node115-native-libs-wave2-census",
            "research/work-items/RE-002-i3929-native-source-licenses",
        ],
        "notes": "#115 links both secp256k1-sys 0.10.0 (z_vendor/secp256k1-sys-0.10.0) and 0.11.0 (z_vendor/secp256k1-sys) with recovery; hl-node links secp256k1-sys 0.10.0 (57 compiled C files audited, MIT COPYING).",
    },
    {
        "crate": "blst",
        "upstream_library": "blst 0.3.17 (BLS12-381)",
        "language": "C + x86-64 asm",
        "node115_version": "0.3.17",
        "node115_version_status": "exact",
        "node115_features": ["portable"],
        "compiler_stamp": "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
        "crate_license": "Apache-2.0",
        "upstream_c_license": "Apache-2.0",
        "evidence_packets": [
            "research/work-items/RE-002-node115-native-libs-wave2-census",
            "research/work-items/RE-002-i11387-crate-version-table",
        ],
        "notes": "127 Wave 2 + 120 Wave 1 matched native windows with portable feature (ADX/BMI2 runtime-dispatched kernels).",
    },
    {
        "crate": "blake3",
        "upstream_library": "BLAKE3 x86-64 SIMD assembly (SSE2/SSE4.1/AVX2/AVX-512)",
        "language": "x86-64 asm + Rust",
        "node115_version": "1.7.0 (panic locations) / 1.8.5 (matched .S kernels)",
        "node115_version_status": "exact",
        "node115_features": [],
        "compiler_stamp": "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
        "crate_license": "CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception",
        "upstream_c_license": "CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception",
        "evidence_packets": [
            "research/work-items/RE-002-node115-native-libs-wave2-census",
            "research/work-items/RE-002-i11387-crate-version-table",
        ],
        "notes": "11 SIMD .S assembly kernels (60,507 B across 0x633a680..0x634935a) matched with 0 non-relocation diffs; panic locations pin Rust wrapper to 1.7.0.",
    },
    {
        "crate": "keccak-asm",
        "upstream_library": "sha3-asm (Keccak-f[1600] x86-64 asm)",
        "language": "x86-64 asm + Rust",
        "node115_version": "0.1.5..0.1.8 (sha3-asm 0.1.8/0.1.9)",
        "node115_version_status": "range",
        "node115_features": [],
        "compiler_stamp": "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
        "crate_license": "MIT",
        "upstream_c_license": "MIT",
        "evidence_packets": [
            "research/work-items/RE-002-node115-keccak-version-compare",
            "research/work-items/RE-002-node115-native-libs-wave2-census",
            "research/work-items/RE-002-i11387-crate-version-table",
        ],
        "notes": "4 native Keccak asm windows (1,197 B across 0x633a000..0x633a4d2) reproduced in Wave 2 / keccak-version-compare.",
    },
    {
        "crate": "compiler-builtins",
        "upstream_library": "Rust 1.95.0 precompiled compiler-builtins (clang 22.1.0-rc2)",
        "language": "C + Rust (sysroot rlib)",
        "node115_version": "rustc 1.95.0 (59807616e 2026-04-14)",
        "node115_version_status": "exact",
        "node115_features": [],
        "compiler_stamp": "clang version 22.1.0-rc2",
        "crate_license": "MIT OR Apache-2.0",
        "upstream_c_license": "MIT OR Apache-2.0",
        "evidence_packets": [
            "research/work-items/RE-001-i11391-r6w11-clang-stamp-origin",
            "research/work-items/RE-002-node115-build-plan",
        ],
        "notes": "Explains the clang version 22.1.0-rc2 .comment stamp via precompiled popcountdi2.o (__popcountdi2 at 0x63f0960..0x63f09c2).",
    },
]


def file_sha256(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def norm_crate(name: str) -> str:
    return re.sub(r"-\d+\.\d+.*$", "", name)


ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EV_CURRENT = 1
ELF64_EHDR_SIZE = 64
ELF64_PHDR_SIZE = 56
ELF64_SHDR_SIZE = 64
ELF64_DYN_SIZE = 16
ELF64_SYM_SIZE = 24
ELF64_VERNEED_SIZE = 16
ELF64_VERNAUX_SIZE = 16
ELF64_VERDEF_SIZE = 20
ELF64_VERDAUX_SIZE = 8

PT_LOAD = 1
PT_DYNAMIC = 2

SHT_NULL = 0
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_NOBITS = 8
SHT_DYNSYM = 11
SHT_GNU_VERDEF = 0x6FFFFFFD
SHT_GNU_VERNEED = 0x6FFFFFFE
SHT_GNU_VERSYM = 0x6FFFFFFF

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_VERDEF = 0x6FFFFFFC
DT_VERDEFNUM = 0x6FFFFFFD
DT_VERNEED = 0x6FFFFFFE
DT_VERNEEDNUM = 0x6FFFFFFF

VER_DEF_CURRENT = 1
VER_NEED_CURRENT = 1


def _validate_elf_path(path) -> Path:
    if not isinstance(path, (str, os.PathLike)):
        raise ValueError(f"invalid ELF path: {path!r}")
    raw = os.fspath(path)
    if type(raw) is not str or not raw:
        raise ValueError(f"invalid ELF path: {path!r}")
    return Path(raw)


def _read_exact(fh, offset: int, size: int, file_size: int, what: str) -> bytes:
    require(
        type(offset) is int
        and type(size) is int
        and type(file_size) is int
        and offset >= 0
        and size >= 0
        and file_size >= 0
        and offset + size <= file_size,
        f"{what} out of file bounds",
    )
    fh.seek(offset)
    data = fh.read(size)
    require(len(data) == size, f"short read for {what}")
    return data


def _read_cstr(strtab: bytes, offset: int, what: str) -> str:
    require(
        type(offset) is int and 0 <= offset < len(strtab),
        f"{what} string offset out of bounds: {offset}",
    )
    end = strtab.find(b"\x00", offset)
    require(end >= 0, f"unterminated string for {what} at offset {offset}")
    try:
        text = strtab[offset:end].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid UTF-8 for {what} at offset {offset}") from exc
    require(len(text) > 0, f"empty string for {what} at offset {offset}")
    return text


def _claim_span(spans: list, start: int, size: int, limit: int, what: str) -> None:
    require(
        type(start) is int
        and type(size) is int
        and type(limit) is int
        and start >= 0
        and size > 0
        and limit >= 0
        and start + size <= limit,
        f"{what} out of bounds: {start}+{size} > {limit}",
    )
    end = start + size
    idx = bisect.bisect_left(spans, (start, end))
    if idx > 0 and spans[idx - 1][1] > start:
        raise ValueError(f"overlapping {what} at offset {start}")
    if idx < len(spans) and end > spans[idx][0]:
        raise ValueError(f"overlapping {what} at offset {start}")
    spans.insert(idx, (start, end))


def _parse_elf64_headers(fh, file_size: int):
    require(type(file_size) is int and file_size >= ELF64_EHDR_SIZE, "ELF file truncated before ELF64 header")
    ehdr = _read_exact(fh, 0, ELF64_EHDR_SIZE, file_size, "ELF64 header")
    (
        e_ident,
        _e_type,
        _e_machine,
        e_version,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = struct.unpack("<16sHHIQQQIHHHHHH", ehdr)
    require(e_ident[:4] == ELF_MAGIC, "expected ELF magic")
    require(e_ident[4] == ELFCLASS64, "expected ELF64 input")
    require(e_ident[5] == ELFDATA2LSB, "expected little-endian ELF64 input")
    require(e_ident[6] == EV_CURRENT and e_version == EV_CURRENT, "unsupported ELF version")
    require(ELF64_EHDR_SIZE <= e_ehsize <= file_size, "invalid ELF64 header size")

    phdrs = []
    if e_phoff != 0 or e_phnum != 0:
        require(
            e_phoff >= e_ehsize and e_phentsize >= ELF64_PHDR_SIZE and e_phnum > 0,
            "invalid ELF64 program header table",
        )
        ph_raw = _read_exact(fh, e_phoff, e_phentsize * e_phnum, file_size, "program header table")
        for idx in range(e_phnum):
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                "<IIQQQQQQ", ph_raw, idx * e_phentsize
            )
            require(p_offset + p_filesz <= file_size, "program header outside file")
            require(p_vaddr + p_memsz <= (1 << 64), "program header span outside address space")
            if p_type in (PT_LOAD, PT_DYNAMIC):
                require(p_filesz <= p_memsz, "program header filesz exceeds memsz")
            phdrs.append(
                dict(
                    p_type=p_type,
                    p_flags=p_flags,
                    p_offset=p_offset,
                    p_vaddr=p_vaddr,
                    p_paddr=p_paddr,
                    p_filesz=p_filesz,
                    p_memsz=p_memsz,
                    p_align=p_align,
                )
            )

    shdrs = []
    if e_shoff != 0 or e_shnum != 0:
        require(e_shoff >= e_ehsize and e_shentsize >= ELF64_SHDR_SIZE, "invalid ELF64 section header table")
        shnum = e_shnum
        if shnum == 0:
            sh0 = _read_exact(fh, e_shoff, ELF64_SHDR_SIZE, file_size, "section header 0")
            shnum = struct.unpack_from("<Q", sh0, 32)[0]
            require(shnum > 0, "empty extended ELF64 section header table")
        sh_raw = _read_exact(fh, e_shoff, e_shentsize * shnum, file_size, "section header table")
        for idx in range(shnum):
            (
                sh_name,
                sh_type,
                sh_flags,
                sh_addr,
                sh_offset,
                sh_size,
                sh_link,
                sh_info,
                sh_addralign,
                sh_entsize,
            ) = struct.unpack_from("<IIQQQQIIQQ", sh_raw, idx * e_shentsize)
            require(sh_addr + sh_size <= (1 << 64), "section span outside address space")
            if sh_type != SHT_NOBITS:
                require(sh_offset + sh_size <= file_size, "section outside file")
            shdrs.append(
                dict(
                    sh_name=sh_name,
                    sh_type=sh_type,
                    sh_flags=sh_flags,
                    sh_addr=sh_addr,
                    sh_offset=sh_offset,
                    sh_size=sh_size,
                    sh_link=sh_link,
                    sh_info=sh_info,
                    sh_addralign=sh_addralign,
                    sh_entsize=sh_entsize,
                )
            )
        require(shdrs[0]["sh_type"] == SHT_NULL, "section header 0 must be SHT_NULL")

    return e_ehsize, phdrs, shdrs


def _vaddr_to_file_range(phdrs, vaddr: int, min_size: int, file_size: int, what: str):
    require(type(vaddr) is int and vaddr >= 0, f"invalid virtual address for {what}")
    require(type(min_size) is int and min_size > 0, f"invalid size for {what}")
    require(type(file_size) is int and file_size >= 0, f"invalid file size for {what}")
    matches = [
        p
        for p in phdrs
        if p["p_type"] == PT_LOAD
        and p["p_filesz"] > 0
        and p["p_vaddr"] <= vaddr
        and vaddr + min_size <= p["p_vaddr"] + p["p_filesz"]
    ]
    require(len(matches) == 1, f"{what} virtual address {vaddr:#x} has no unique PT_LOAD mapping")
    seg = matches[0]
    offset = seg["p_offset"] + (vaddr - seg["p_vaddr"])
    avail = (seg["p_vaddr"] + seg["p_filesz"]) - vaddr
    require(offset + min_size <= file_size and offset + avail <= file_size, f"{what} outside file")
    return offset, avail


def _parse_dynamic_entries(dyn_bytes: bytes):
    require(
        len(dyn_bytes) >= ELF64_DYN_SIZE and len(dyn_bytes) % ELF64_DYN_SIZE == 0,
        "invalid .dynamic size",
    )
    needed_offsets = []
    singular = {}
    saw_null = False
    for off in range(0, len(dyn_bytes), ELF64_DYN_SIZE):
        d_tag, d_val = struct.unpack_from("<QQ", dyn_bytes, off)
        if d_tag == DT_NULL:
            saw_null = True
            break
        if d_tag == DT_NEEDED:
            needed_offsets.append(d_val)
        elif d_tag in (DT_STRTAB, DT_STRSZ, DT_VERNEED, DT_VERNEEDNUM, DT_VERDEF, DT_VERDEFNUM):
            require(d_tag not in singular, f"duplicate dynamic tag {d_tag:#x}")
            singular[d_tag] = d_val
    require(saw_null, ".dynamic section missing DT_NULL terminator")
    return needed_offsets, singular


def _parse_verneed_bytes_with_indices(vn_bytes: bytes, strtab: bytes, expected_count: int):
    require(type(expected_count) is int and expected_count >= 0, "invalid VERNEED entry count")
    if expected_count == 0:
        require(len(vn_bytes) == 0, "non-empty SHT_GNU_verneed with zero entries")
        return {}, {}
    require(len(vn_bytes) >= ELF64_VERNEED_SIZE, "truncated SHT_GNU_verneed section")
    verneed = {}
    idx_to_lib_tag = {}
    spans = []
    vn_off = 0
    for idx in range(expected_count):
        _claim_span(spans, vn_off, ELF64_VERNEED_SIZE, len(vn_bytes), "Elf64_Verneed")
        vn_version, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from("<HHIII", vn_bytes, vn_off)
        require(vn_version == VER_NEED_CURRENT, f"unsupported Elf64_Verneed version: {vn_version}")
        filename = _read_cstr(strtab, vn_file, "verneed filename")
        require(filename not in verneed, f"duplicate verneed file entry: {filename}")
        tags = []
        if vn_cnt > 0:
            require(vn_aux > 0, f"missing vn_aux for {filename} with vn_cnt={vn_cnt}")
            aux_off = vn_off + vn_aux
            for aux_idx in range(vn_cnt):
                _claim_span(spans, aux_off, ELF64_VERNAUX_SIZE, len(vn_bytes), "Elf64_Vernaux")
                _vna_hash, _vna_flags, vna_other, vna_name, vna_next = struct.unpack_from(
                    "<IHHII", vn_bytes, aux_off
                )
                tag_name = _read_cstr(strtab, vna_name, f"verneed tag for {filename}")
                tags.append(tag_name)
                ver_idx = vna_other & 0x7FFF
                if ver_idx >= 2:
                    idx_to_lib_tag[ver_idx] = (filename, tag_name)
                if aux_idx + 1 < vn_cnt:
                    require(vna_next > 0, f"truncated vernaux chain for {filename}")
                    aux_off += vna_next
                else:
                    require(vna_next == 0, f"unexpected trailing vernaux entry for {filename}")
        else:
            require(vn_aux == 0, f"unexpected vn_aux for {filename} with vn_cnt=0")
        verneed[filename] = tags
        if idx + 1 < expected_count:
            require(vn_next > 0, "truncated verneed chain")
            vn_off += vn_next
        else:
            require(vn_next == 0, "unexpected trailing verneed entry")
    return verneed, idx_to_lib_tag


def _parse_verneed_bytes(vn_bytes: bytes, strtab: bytes, expected_count: int):
    verneed, _ = _parse_verneed_bytes_with_indices(vn_bytes, strtab, expected_count)
    return verneed


def _parse_verdef_bytes(vd_bytes: bytes, strtab: bytes, expected_count: int):
    require(type(expected_count) is int and expected_count >= 0, "invalid VERDEF entry count")
    if expected_count == 0:
        require(len(vd_bytes) == 0, "non-empty SHT_GNU_verdef with zero entries")
        return set()
    require(len(vd_bytes) >= ELF64_VERDEF_SIZE, "truncated SHT_GNU_verdef section")
    names = set()
    spans = []
    vd_off = 0
    for idx in range(expected_count):
        _claim_span(spans, vd_off, ELF64_VERDEF_SIZE, len(vd_bytes), "Elf64_Verdef")
        vd_version, _vd_flags, _vd_ndx, vd_cnt, _vd_hash, vd_aux, vd_next = struct.unpack_from(
            "<HHHHIII", vd_bytes, vd_off
        )
        require(vd_version == VER_DEF_CURRENT, f"unsupported Elf64_Verdef version: {vd_version}")
        require(vd_cnt >= 1 and vd_aux > 0, "invalid Elf64_Verdef aux metadata")
        aux_off = vd_off + vd_aux
        for aux_idx in range(vd_cnt):
            _claim_span(spans, aux_off, ELF64_VERDAUX_SIZE, len(vd_bytes), "Elf64_Verdaux")
            vda_name, vda_next = struct.unpack_from("<II", vd_bytes, aux_off)
            tag = _read_cstr(strtab, vda_name, "verdef tag")
            if aux_idx == 0:
                names.add(tag)
            if aux_idx + 1 < vd_cnt:
                require(vda_next > 0, "truncated verdaux chain")
                aux_off += vda_next
            else:
                require(vda_next == 0, "unexpected trailing verdaux entry")
        if idx + 1 < expected_count:
            require(vd_next > 0, "truncated verdef chain")
            vd_off += vd_next
        else:
            require(vd_next == 0, "unexpected trailing verdef entry")
    return names


def _parse_elf64_dynamic_and_versions_python(path: Path):
    path = _validate_elf_path(path)
    with path.open("rb") as fh:
        file_size = os.fstat(fh.fileno()).st_size
        e_ehsize, phdrs, shdrs = _parse_elf64_headers(fh, file_size)

        if shdrs:
            dyn_secs = [s for s in shdrs if s["sh_type"] == SHT_DYNAMIC]
            require(len(dyn_secs) == 1, f"expected 1 SHT_DYNAMIC section, found {len(dyn_secs)}")
            dyn_sec = dyn_secs[0]
            require(dyn_sec["sh_offset"] >= e_ehsize, "SHT_DYNAMIC overlaps ELF64 header")
            require(dyn_sec["sh_entsize"] == ELF64_DYN_SIZE, "invalid SHT_DYNAMIC sh_entsize")

            pt_dyns = [p for p in phdrs if p["p_type"] == PT_DYNAMIC]
            if pt_dyns:
                require(len(pt_dyns) == 1, f"expected 1 PT_DYNAMIC segment, found {len(pt_dyns)}")
                pt_dyn = pt_dyns[0]
                require(
                    pt_dyn["p_offset"] == dyn_sec["sh_offset"]
                    and pt_dyn["p_vaddr"] == dyn_sec["sh_addr"]
                    and pt_dyn["p_filesz"] == dyn_sec["sh_size"],
                    "PT_DYNAMIC does not match SHT_DYNAMIC",
                )

            str_idx = dyn_sec["sh_link"]
            require(0 < str_idx < len(shdrs), f"invalid SHT_DYNAMIC sh_link: {str_idx}")
            dynstr_sec = shdrs[str_idx]
            require(dynstr_sec["sh_type"] == SHT_STRTAB, "SHT_DYNAMIC sh_link is not SHT_STRTAB")
            require(dynstr_sec["sh_offset"] >= e_ehsize, "linked SHT_STRTAB overlaps ELF64 header")
            dynstr_bytes = _read_exact(
                fh, dynstr_sec["sh_offset"], dynstr_sec["sh_size"], file_size, ".dynstr"
            )

            dyn_bytes = _read_exact(
                fh, dyn_sec["sh_offset"], dyn_sec["sh_size"], file_size, ".dynamic"
            )
            needed_offsets, singular = _parse_dynamic_entries(dyn_bytes)
            if DT_STRTAB in singular:
                require(
                    singular[DT_STRTAB] == dynstr_sec["sh_addr"],
                    "DT_STRTAB does not match linked SHT_STRTAB address",
                )
            if DT_STRSZ in singular:
                require(
                    0 < singular[DT_STRSZ] <= len(dynstr_bytes),
                    "DT_STRSZ out of bounds for linked SHT_STRTAB",
                )
                dynstr_view = dynstr_bytes[: singular[DT_STRSZ]]
            else:
                dynstr_view = dynstr_bytes

            needed = [_read_cstr(dynstr_view, off, "DT_NEEDED") for off in needed_offsets]

            vn_secs = [s for s in shdrs if s["sh_type"] == SHT_GNU_VERNEED]
            require(len(vn_secs) <= 1, f"expected at most 1 SHT_GNU_verneed section, found {len(vn_secs)}")
            has_dt_vn = DT_VERNEED in singular or DT_VERNEEDNUM in singular
            if has_dt_vn:
                require(
                    DT_VERNEED in singular and DT_VERNEEDNUM in singular,
                    "incomplete DT_VERNEED/DT_VERNEEDNUM pair",
                )
            if vn_secs:
                vn_sec = vn_secs[0]
                require(vn_sec["sh_offset"] >= e_ehsize, "SHT_GNU_verneed overlaps ELF64 header")
                if has_dt_vn:
                    require(
                        singular[DT_VERNEED] == vn_sec["sh_addr"],
                        "DT_VERNEED does not match SHT_GNU_verneed address",
                    )
                    require(
                        singular[DT_VERNEEDNUM] == vn_sec["sh_info"],
                        "DT_VERNEEDNUM does not match SHT_GNU_verneed sh_info",
                    )
                vn_str_idx = vn_sec["sh_link"]
                require(0 < vn_str_idx < len(shdrs), f"invalid SHT_GNU_verneed sh_link: {vn_str_idx}")
                vn_str_sec = shdrs[vn_str_idx]
                require(vn_str_sec["sh_type"] == SHT_STRTAB, "SHT_GNU_verneed sh_link is not SHT_STRTAB")
                require(vn_str_sec["sh_offset"] >= e_ehsize, "verneed SHT_STRTAB overlaps ELF64 header")
                vn_str_bytes = (
                    dynstr_view
                    if vn_str_idx == str_idx
                    else _read_exact(fh, vn_str_sec["sh_offset"], vn_str_sec["sh_size"], file_size, "verneed strtab")
                )
                vn_bytes = _read_exact(
                    fh, vn_sec["sh_offset"], vn_sec["sh_size"], file_size, ".gnu.version_r"
                )
                verneed = _parse_verneed_bytes(vn_bytes, vn_str_bytes, vn_sec["sh_info"])
            else:
                require(
                    not has_dt_vn or singular[DT_VERNEEDNUM] == 0,
                    "DT_VERNEED present without SHT_GNU_verneed section",
                )
                verneed = {}

            vd_secs = [s for s in shdrs if s["sh_type"] == SHT_GNU_VERDEF]
            require(len(vd_secs) <= 1, f"expected at most 1 SHT_GNU_verdef section, found {len(vd_secs)}")
            has_dt_vd = DT_VERDEF in singular or DT_VERDEFNUM in singular
            if has_dt_vd:
                require(
                    DT_VERDEF in singular and DT_VERDEFNUM in singular,
                    "incomplete DT_VERDEF/DT_VERDEFNUM pair",
                )
            if vd_secs:
                vd_sec = vd_secs[0]
                require(vd_sec["sh_offset"] >= e_ehsize, "SHT_GNU_verdef overlaps ELF64 header")
                if has_dt_vd:
                    require(
                        singular[DT_VERDEF] == vd_sec["sh_addr"],
                        "DT_VERDEF does not match SHT_GNU_verdef address",
                    )
                    require(
                        singular[DT_VERDEFNUM] == vd_sec["sh_info"],
                        "DT_VERDEFNUM does not match SHT_GNU_verdef sh_info",
                    )
                vd_str_idx = vd_sec["sh_link"]
                require(0 < vd_str_idx < len(shdrs), f"invalid SHT_GNU_verdef sh_link: {vd_str_idx}")
                vd_str_sec = shdrs[vd_str_idx]
                require(vd_str_sec["sh_type"] == SHT_STRTAB, "SHT_GNU_verdef sh_link is not SHT_STRTAB")
                require(vd_str_sec["sh_offset"] >= e_ehsize, "verdef SHT_STRTAB overlaps ELF64 header")
                vd_str_bytes = (
                    dynstr_view
                    if vd_str_idx == str_idx
                    else _read_exact(fh, vd_str_sec["sh_offset"], vd_str_sec["sh_size"], file_size, "verdef strtab")
                )
                vd_bytes = _read_exact(
                    fh, vd_sec["sh_offset"], vd_sec["sh_size"], file_size, ".gnu.version_d"
                )
                verdef = _parse_verdef_bytes(vd_bytes, vd_str_bytes, vd_sec["sh_info"])
            else:
                require(
                    not has_dt_vd or singular[DT_VERDEFNUM] == 0,
                    "DT_VERDEF present without SHT_GNU_verdef section",
                )
                verdef = set()

            return needed, verneed, verdef, True

        # Section-stripped ELF64 fallback via PT_DYNAMIC + PT_LOAD.
        pt_dyns = [p for p in phdrs if p["p_type"] == PT_DYNAMIC]
        require(len(pt_dyns) == 1, f"expected 1 PT_DYNAMIC segment, found {len(pt_dyns)}")
        pt_dyn = pt_dyns[0]
        require(pt_dyn["p_offset"] >= e_ehsize, "PT_DYNAMIC overlaps ELF64 header")
        dyn_bytes = _read_exact(fh, pt_dyn["p_offset"], pt_dyn["p_filesz"], file_size, "PT_DYNAMIC")
        needed_offsets, singular = _parse_dynamic_entries(dyn_bytes)
        require(DT_STRTAB in singular and DT_STRSZ in singular, "PT_DYNAMIC requires DT_STRTAB and DT_STRSZ")
        require(singular[DT_STRSZ] > 0, "DT_STRSZ must be positive")
        str_off, _ = _vaddr_to_file_range(phdrs, singular[DT_STRTAB], singular[DT_STRSZ], file_size, "DT_STRTAB")
        require(str_off >= e_ehsize, "DT_STRTAB overlaps ELF64 header")
        dynstr_bytes = _read_exact(fh, str_off, singular[DT_STRSZ], file_size, "DT_STRTAB")
        needed = [_read_cstr(dynstr_bytes, off, "DT_NEEDED") for off in needed_offsets]

        if DT_VERNEED in singular or DT_VERNEEDNUM in singular:
            require(
                DT_VERNEED in singular and DT_VERNEEDNUM in singular,
                "incomplete DT_VERNEED/DT_VERNEEDNUM pair",
            )
            if singular[DT_VERNEEDNUM] == 0:
                verneed = {}
            else:
                vn_off, vn_avail = _vaddr_to_file_range(
                    phdrs, singular[DT_VERNEED], ELF64_VERNEED_SIZE, file_size, "DT_VERNEED"
                )
                require(vn_off >= e_ehsize, "DT_VERNEED overlaps ELF64 header")
                vn_bytes = _read_exact(fh, vn_off, vn_avail, file_size, "DT_VERNEED")
                verneed = _parse_verneed_bytes(vn_bytes, dynstr_bytes, singular[DT_VERNEEDNUM])
        else:
            verneed = {}

        if DT_VERDEF in singular or DT_VERDEFNUM in singular:
            require(
                DT_VERDEF in singular and DT_VERDEFNUM in singular,
                "incomplete DT_VERDEF/DT_VERDEFNUM pair",
            )
            if singular[DT_VERDEFNUM] == 0:
                verdef = set()
            else:
                vd_off, vd_avail = _vaddr_to_file_range(
                    phdrs, singular[DT_VERDEF], ELF64_VERDEF_SIZE, file_size, "DT_VERDEF"
                )
                require(vd_off >= e_ehsize, "DT_VERDEF overlaps ELF64 header")
                vd_bytes = _read_exact(fh, vd_off, vd_avail, file_size, "DT_VERDEF")
                verdef = _parse_verdef_bytes(vd_bytes, dynstr_bytes, singular[DT_VERDEFNUM])
        else:
            verdef = set()

        return needed, verneed, verdef, False


def parse_elf_dynamic_symbols_python(path: Path):
    """Pure-Python ELF64 reader mapping every imported UND dynamic symbol to (soname, verneed_tag) or unversioned."""
    path = _validate_elf_path(path)
    with path.open("rb") as fh:
        file_size = os.fstat(fh.fileno()).st_size
        e_ehsize, _phdrs, shdrs = _parse_elf64_headers(fh, file_size)
        require(bool(shdrs), "ELF64 section headers required for .dynsym closure")
        dynsym_secs = [s for s in shdrs if s["sh_type"] == SHT_DYNSYM]
        require(len(dynsym_secs) == 1, f"expected 1 SHT_DYNSYM section, found {len(dynsym_secs)}")
        dynsym_sec = dynsym_secs[0]
        require(dynsym_sec["sh_offset"] >= e_ehsize, "SHT_DYNSYM overlaps ELF64 header")
        require(
            dynsym_sec["sh_entsize"] == ELF64_SYM_SIZE and dynsym_sec["sh_size"] % ELF64_SYM_SIZE == 0,
            "invalid SHT_DYNSYM entsize/size",
        )
        n_syms = dynsym_sec["sh_size"] // ELF64_SYM_SIZE
        str_idx = dynsym_sec["sh_link"]
        require(0 < str_idx < len(shdrs) and shdrs[str_idx]["sh_type"] == SHT_STRTAB, "invalid SHT_DYNSYM sh_link")
        strtab = _read_exact(fh, shdrs[str_idx]["sh_offset"], shdrs[str_idx]["sh_size"], file_size, "dynsym strtab")
        sym_bytes = _read_exact(fh, dynsym_sec["sh_offset"], dynsym_sec["sh_size"], file_size, ".dynsym")

        idx_to_lib_tag = {}
        vn_secs = [s for s in shdrs if s["sh_type"] == SHT_GNU_VERNEED]
        if vn_secs:
            vn_sec = vn_secs[0]
            vn_str_idx = vn_sec["sh_link"]
            require(0 < vn_str_idx < len(shdrs) and shdrs[vn_str_idx]["sh_type"] == SHT_STRTAB, "invalid verneed strtab")
            vn_str = (
                strtab
                if vn_str_idx == str_idx
                else _read_exact(fh, shdrs[vn_str_idx]["sh_offset"], shdrs[vn_str_idx]["sh_size"], file_size, "verneed strtab")
            )
            vn_bytes = _read_exact(fh, vn_sec["sh_offset"], vn_sec["sh_size"], file_size, ".gnu.version_r")
            _, idx_to_lib_tag = _parse_verneed_bytes_with_indices(vn_bytes, vn_str, vn_sec["sh_info"])

        vs_secs = [s for s in shdrs if s["sh_type"] == SHT_GNU_VERSYM]
        versym_bytes = None
        if vs_secs:
            require(len(vs_secs) == 1, "expected at most 1 SHT_GNU_versym section")
            vs_sec = vs_secs[0]
            require(vs_sec["sh_size"] == n_syms * 2, "SHT_GNU_versym length mismatch with SHT_DYNSYM")
            versym_bytes = _read_exact(fh, vs_sec["sh_offset"], vs_sec["sh_size"], file_size, ".gnu.version")

        by_lib_tag = defaultdict(lambda: defaultdict(list))
        unversioned = []
        for idx in range(n_syms):
            st_name, _st_info, _st_other, st_shndx, _st_val, _st_size = struct.unpack_from(
                "<IBBHQQ", sym_bytes, idx * ELF64_SYM_SIZE
            )
            if st_shndx == 0 and st_name != 0:
                name = _read_cstr(strtab, st_name, "dynsym name")
                if versym_bytes is not None:
                    vidx = struct.unpack_from("<H", versym_bytes, idx * 2)[0] & 0x7FFF
                    if vidx in idx_to_lib_tag:
                        lib, tag = idx_to_lib_tag[vidx]
                        by_lib_tag[lib][tag].append(name)
                        continue
                unversioned.append(name)

        return (
            {lib: {tag: sorted(syms) for tag, syms in sorted(tags.items())} for lib, tags in sorted(by_lib_tag.items())},
            sorted(unversioned),
        )


class _ReadelfUnavailable(Exception):
    """Raised when external readelf cannot run or emits non-GNU/errored output."""


def parse_elf_dynamic_python(path: Path):
    needed, verneed, _verdef, _has_sections = _parse_elf64_dynamic_and_versions_python(path)
    return needed, verneed


def _parse_readelf_dynamic_output(out: str):
    saw_dynamic = False
    section = None
    needed = []
    cur = None
    verneed = {}
    for line in out.splitlines():
        if line.startswith("Dynamic section at offset "):
            saw_dynamic = True
            section = "dynamic"
            cur = None
            continue
        if line.startswith("Version needs section "):
            section = "verneed"
            cur = None
            continue
        if line.startswith(("Version symbols section ", "Version definition section ")):
            section = "other"
            cur = None
            continue
        if section == "dynamic":
            m_need = re.search(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", line)
            if m_need:
                needed.append(m_need.group(1))
        elif section == "verneed":
            m = re.search(r"File:\s+(\S+)", line)
            if m:
                cur = m.group(1)
                verneed.setdefault(cur, [])
            m2 = re.search(r"Name:\s+(\S+)\s+Flags:", line)
            if m2 and cur:
                verneed[cur].append(m2.group(1))
    if not saw_dynamic:
        raise _ReadelfUnavailable("readelf output missing Dynamic section")
    return needed, verneed


def parse_elf_dynamic_readelf(path: Path, readelf_bin: str = "readelf"):
    path = _validate_elf_path(path)
    try:
        proc = subprocess.run(
            [readelf_bin, "-d", "-V", "--", str(path)],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            check=False,
        )
    except (OSError, UnicodeDecodeError) as exc:
        raise _ReadelfUnavailable(f"readelf invocation failed for {path}: {exc}") from exc
    if proc.returncode != 0 or proc.stderr.strip():
        detail = proc.stderr.strip() or f"exit status {proc.returncode}"
        raise _ReadelfUnavailable(f"readelf failed for {path}: {detail}")
    return _parse_readelf_dynamic_output(proc.stdout)


def parse_elf_dynamic(path: Path):
    path = _validate_elf_path(path)
    py_needed, py_verneed, _py_verdef, has_sections = _parse_elf64_dynamic_and_versions_python(path)
    readelf_bin = shutil.which("readelf")
    if readelf_bin is not None and has_sections:
        try:
            re_needed, re_verneed = parse_elf_dynamic_readelf(path, readelf_bin=readelf_bin)
        except _ReadelfUnavailable:
            return py_needed, py_verneed
        require(
            re_needed == py_needed and re_verneed == py_verneed,
            f"readelf and pure-Python ELF64 dynamic metadata disagree for {path}",
        )
    return py_needed, py_verneed


def parse_elf_defined_versions_python(path: Path):
    _needed, _verneed, verdef, _has_sections = _parse_elf64_dynamic_and_versions_python(path)
    return verdef


def parse_elf_defined_versions_readelf(path: Path, readelf_bin: str = "readelf"):
    path = _validate_elf_path(path)
    try:
        proc = subprocess.run(
            [readelf_bin, "-V", "--", str(path)],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            check=False,
        )
    except (OSError, UnicodeDecodeError) as exc:
        raise _ReadelfUnavailable(f"readelf -V invocation failed for {path}: {exc}") from exc
    if proc.returncode != 0 or proc.stderr.strip():
        detail = proc.stderr.strip() or f"exit status {proc.returncode}"
        raise _ReadelfUnavailable(f"readelf -V failed for {path}: {detail}")
    saw_gnu_v = False
    in_verdef = False
    have = set()
    for line in proc.stdout.splitlines():
        if line == "No version information found in this file.":
            saw_gnu_v = True
            in_verdef = False
            continue
        if line.startswith("Version definition section "):
            saw_gnu_v = True
            in_verdef = True
            continue
        if line.startswith(("Version symbols section ", "Version needs section ")):
            saw_gnu_v = True
            in_verdef = False
            continue
        if in_verdef:
            m = re.search(r"Name:\s+(\S+)", line)
            if m:
                have.add(m.group(1))
    if not saw_gnu_v:
        raise _ReadelfUnavailable("readelf -V output missing GNU version header")
    return have


def parse_elf_defined_versions(path: Path):
    path = _validate_elf_path(path)
    _py_needed, _py_verneed, py_verdef, has_sections = _parse_elf64_dynamic_and_versions_python(path)
    readelf_bin = shutil.which("readelf")
    if readelf_bin is not None and has_sections:
        try:
            re_verdef = parse_elf_defined_versions_readelf(path, readelf_bin=readelf_bin)
        except _ReadelfUnavailable:
            return py_verdef
        require(
            re_verdef == py_verdef,
            f"readelf -V and pure-Python ELF64 verdef metadata disagree for {path}",
        )
    return py_verdef


def collect_src_vendors():
    by_name = defaultdict(list)
    for ct in sorted((ROOT / "src").glob("*/vendor/*/Cargo.toml")):
        txt = ct.read_text(errors="ignore")
        m_name = re.search(r'^name\s*=\s*"([^"]+)"', txt, re.M)
        m_ver = re.search(r'^version\s*=\s*"([^"]+)"', txt, re.M)
        m_lic = re.search(r'^license(?:-file)?\s*=\s*"([^"]+)"', txt, re.M)
        if not m_name:
            continue
        by_name[m_name.group(1)].append(
            dict(
                version=m_ver.group(1) if m_ver else None,
                license=m_lic.group(1) if m_lic else None,
                path=ct.parent.relative_to(ROOT).as_posix(),
            )
        )
    return by_name


def parse_lock_packages(lock_path: Path):
    txt = lock_path.read_text()
    pkgs = {}
    external = []
    for block in txt.split("[[package]]")[1:]:
        m_n = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        m_v = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        m_s = re.search(r'^source\s*=\s*"([^"]+)"', block, re.M)
        if not m_n:
            continue
        name = m_n.group(1)
        ver = m_v.group(1) if m_v else None
        src = m_s.group(1) if m_s else None
        pkgs.setdefault(name, []).append(ver)
        if src:
            external.append(dict(name=name, version=ver, source=src))
    return pkgs, external


def hl_node_expected_dt_needed(hl_pkgs: dict) -> set:
    """Derive the Linux x86-64 DT_NEEDED set linked by src/hl-node from its Cargo.lock closure."""
    linked = {"libgcc_s.so.1", "libc.so.6", "ld-linux-x86-64.so.2"}
    if "librocksdb-sys" in hl_pkgs and "rocksdb" in hl_pkgs:
        linked.update({"libstdc++.so.6", "libm.so.6"})
    if "openssl-sys" in hl_pkgs and "native-tls" in hl_pkgs:
        linked.update({"libssl.so.3", "libcrypto.so.3"})
    return linked


def verify_rebuilt_hl_node_elf(bin_path: Path, target_needed: list, target_verneed: dict) -> dict:
    """Verify an actual compiled Linux x86-64 hl-node ELF binary against target #115 DT_NEEDED & VERNEED."""
    rebuilt_needed, rebuilt_verneed = parse_elf_dynamic(bin_path)
    rebuilt_by_lib_tag, rebuilt_unver = parse_elf_dynamic_symbols_python(bin_path)
    require(
        set(rebuilt_needed) == set(target_needed),
        f"rebuilt hl-node DT_NEEDED mismatch: got {rebuilt_needed}, expected set {target_needed}",
    )
    verneed_subset_ok = True
    per_lib = {}
    for lib in target_needed:
        got_tags = rebuilt_verneed.get(lib, [])
        target_tags = set(target_verneed.get(lib, []))
        extra = sorted(set(got_tags) - target_tags)
        if extra:
            verneed_subset_ok = False
        require(not extra, f"rebuilt hl-node introduces VERNEED tags absent from #115 for {lib}: {extra}")
        got_syms = sum(len(v) for v in rebuilt_by_lib_tag.get(lib, {}).values())
        per_lib[lib] = dict(
            verneed_count=len(got_tags),
            verneed_tags=got_tags,
            imported_symbol_count=got_syms,
        )
    return dict(
        dt_needed=rebuilt_needed,
        dt_needed_set_equals_target=True,
        verneed_total=sum(len(v) for v in rebuilt_verneed.values()),
        verneed_strict_subset_of_target=verneed_subset_ok,
        versioned_und_symbols=sum(r["imported_symbol_count"] for r in per_lib.values()),
        unversioned_und_symbols=len(rebuilt_unver),
        per_library=per_lib,
    )


def build_audit(hl_node_bin: Path | None = None):
    require(file_sha256(NODE_PATH) == NODE_SHA256, "target #115 digest mismatch")
    inv = json.loads(INV_PATH.read_text())
    hl_pkgs, hl_external = parse_lock_packages(HL_LOCK)
    src_vendors = collect_src_vendors()

    src_lock_count = 0
    src_lock_external = []
    for lp in sorted((ROOT / "src").glob("*/Cargo.lock")):
        src_lock_count += 1
        _, exts = parse_lock_packages(lp)
        if exts:
            src_lock_external.append(dict(lock=lp.relative_to(ROOT).as_posix(), external=exts))

    reg = load_registry(ROOT)
    dep_totals = defaultdict(lambda: [0, 0])
    label_hits = defaultdict(lambda: [0, 0])
    z_list = inv["vendored"]
    z_bases = {norm_crate(e["directory"]) for e in z_list}
    for w in reg["windows"]:
        sz = w["end"] - w["start"]
        dep = w.get("dependency") or "first-party"
        dep_totals[dep][0] += 1
        dep_totals[dep][1] += sz
        if dep in ("vendored-crates", "native-libraries", "zstandard", "socket2"):
            lbl = w.get("label", "").lower()
            for base in z_bases:
                b_us = base.replace("-", "_")
                if (
                    lbl.startswith(base)
                    or lbl.startswith(b_us)
                    or f" {base}" in lbl
                    or f" {b_us}" in lbl
                    or f"{b_us}::" in lbl
                ):
                    label_hits[base][0] += 1
                    label_hits[base][1] += sz
                    break

    crate_records = []
    counts = Counter()
    for entry in sorted(z_list, key=lambda e: e["directory"]):
        dname = entry["directory"]
        base = norm_crate(dname)
        alt = base.replace("-", "_")
        in_hl = sorted(set(hl_pkgs.get(base, []) + hl_pkgs.get(alt, [])))
        vend_entries = src_vendors.get(base, []) + (src_vendors.get(alt, []) if alt != base else [])
        vend_vers = sorted({v["version"] for v in vend_entries if v["version"]})
        vend_lics = sorted({v["license"] for v in vend_entries if v["license"]})
        if in_hl:
            status = "in_hl_node_lock"
        elif vend_entries:
            status = "vendored_in_src_only"
        else:
            status = "open_not_in_src"
        counts[status] += 1
        matched_w, matched_b = label_hits.get(base, [0, 0])
        crate_records.append(
            dict(
                directory=dname,
                crate=base,
                version_in_path=entry.get("version_in_path"),
                source_file_count=len(entry.get("source_files", [])),
                status=status,
                hl_node_versions=in_hl,
                src_vendor_versions=vend_vers,
                observed_licenses=vend_lics,
                matched_text_windows_approx=matched_w,
                matched_text_bytes_approx=matched_b,
            )
        )

    needed_115, verneed_115 = parse_elf_dynamic(NODE_PATH)
    by_lib_tag_115, unver_115 = parse_elf_dynamic_symbols_python(NODE_PATH)
    hl_linked_set = hl_node_expected_dt_needed(hl_pkgs)

    rebuilt_elf_report = None
    if hl_node_bin is not None:
        rebuilt_elf_report = verify_rebuilt_hl_node_elf(hl_node_bin, needed_115, verneed_115)

    syslib_records = []
    for lib in needed_115:
        req_vers = verneed_115.get(lib, [])
        sys_path = Path("/lib/x86_64-linux-gnu") / lib
        if not sys_path.exists():
            sys_path = Path("/lib64") / lib
        host_ok = False
        missing_vers = req_vers
        if sys_path.exists():
            have = parse_elf_defined_versions(sys_path)
            missing_vers = [v for v in req_vers if v not in have]
            host_ok = len(missing_vers) == 0
        prov = UBUNTU2404_SYSLIB_PROVENANCE[lib]
        lib_syms = by_lib_tag_115.get(lib, {})
        sym_count = sum(len(v) for v in lib_syms.values())
        syslib_records.append(
            dict(
                soname=lib,
                verneed_count=len(req_vers),
                verneed_tags=req_vers,
                imported_symbol_count=sym_count,
                imported_symbol_counts_by_tag={t: len(lib_syms.get(t, [])) for t in req_vers},
                ubuntu2404_package=prov["ubuntu2404_package"],
                ubuntu2404_version_observed=prov["ubuntu2404_version_observed"],
                system_license=prov["system_license"],
                hl_node_link_provider=prov["hl_node_link_provider"],
                ubuntu2404_runtime_present=sys_path.exists(),
                ubuntu2404_verneed_satisfied=host_ok,
                ubuntu2404_verneed_missing=missing_vers,
                in_current_hl_node_dt_needed=lib in hl_linked_set,
            )
        )

    static_native_records = []
    for spec in STATIC_NATIVE_LIBRARIES_SPEC:
        c = spec["crate"]
        alt = c.replace("-", "_")
        in_hl = sorted(set(hl_pkgs.get(c, []) + hl_pkgs.get(alt, [])))
        vend_entries = src_vendors.get(c, []) + (src_vendors.get(alt, []) if alt != c else [])
        vend_vers = sorted({v["version"] for v in vend_entries if v["version"]})
        rec = dict(spec)
        rec["hl_node_lock_versions"] = in_hl
        rec["src_vendor_versions"] = vend_vers
        static_native_records.append(rec)

    versioned_sym_total = sum(r["imported_symbol_count"] for r in syslib_records)
    dynamic_symbol_closure = dict(
        total_und_symbols=versioned_sym_total + len(unver_115),
        versioned_und_symbols=versioned_sym_total,
        unversioned_und_symbols=len(unver_115),
        unversioned_symbols=unver_115,
        openssl_libssl_symbols=by_lib_tag_115.get("libssl.so.3", {}).get("OPENSSL_3.0.0", []),
        openssl_libcrypto_symbols=by_lib_tag_115.get("libcrypto.so.3", {}).get("OPENSSL_3.0.0", []),
        libm_symbols=sorted(
            s for syms in by_lib_tag_115.get("libm.so.6", {}).values() for s in syms
        ),
        libgcc_s_symbols=sorted(
            s for syms in by_lib_tag_115.get("libgcc_s.so.1", {}).values() for s in syms
        ),
        ld_linux_symbols=sorted(
            s for syms in by_lib_tag_115.get("ld-linux-x86-64.so.2", {}).values() for s in syms
        ),
    )

    all_vendor_dirs = sum(len(v) for v in src_vendors.values())
    license_closure = dict(
        rr05_bom_packet="research/work-items/RE-002-i3929-release-source-license-bom",
        rr05_native_c_packet="research/work-items/RE-002-i3929-native-source-licenses",
        rr05_zforks_packet="research/work-items/RE-002-i3929-zforks-closure-and-license-audit",
        notice_collector="src/hl-node/collect-notices.sh",
        src_vendor_directories_counted=all_vendor_dirs,
        static_native_libraries_audited=len(static_native_records),
        static_native_copyleft_only_count=0,
        dynamic_syslibs_audited=len(syslib_records),
        dynamic_syslib_licenses=sorted({r["system_license"] for r in syslib_records}),
    )

    doc = dict(
        schema_version=2,
        target_sha256=NODE_SHA256,
        inventory_sha256=file_sha256(INV_PATH),
        hl_node_lock_sha256=file_sha256(HL_LOCK),
        rr03_status="open",
        summary=dict(
            z_vendor_total=len(crate_records),
            in_hl_node_lock=counts["in_hl_node_lock"],
            vendored_in_src_only=counts["vendored_in_src_only"],
            open_not_in_src=counts["open_not_in_src"],
            hl_node_lock_packages=sum(len(v) for v in hl_pkgs.values()),
            hl_node_lock_external_sources=len(hl_external),
            top_level_src_locks_audited=src_lock_count,
            top_level_src_locks_with_external_sources=len(src_lock_external),
            dt_needed_target_total=len(needed_115),
            dt_needed_in_current_hl_node=sum(1 for r in syslib_records if r["in_current_hl_node_dt_needed"]),
            dt_needed_missing_from_hl_node=sum(1 for r in syslib_records if not r["in_current_hl_node_dt_needed"]),
            verneed_target_total=sum(r["verneed_count"] for r in syslib_records),
            verneed_satisfied_on_ubuntu2404=sum(
                r["verneed_count"] - len(r["ubuntu2404_verneed_missing"]) for r in syslib_records
            ),
            dynamic_und_symbols_total=dynamic_symbol_closure["total_und_symbols"],
            dynamic_und_symbols_versioned=dynamic_symbol_closure["versioned_und_symbols"],
            dynamic_und_symbols_unversioned=dynamic_symbol_closure["unversioned_und_symbols"],
            static_native_libraries_total=len(static_native_records),
            dependency_text_coverage={
                k: dict(windows=v[0], bytes=v[1]) for k, v in sorted(dep_totals.items())
            },
        ),
        dt_needed=syslib_records,
        dynamic_symbol_closure=dynamic_symbol_closure,
        static_native_libraries=static_native_records,
        license_closure=license_closure,
        z_vendor_crates=crate_records,
    )
    if rebuilt_elf_report is not None:
        doc["rebuilt_hl_node_elf_verification"] = rebuilt_elf_report
    return doc


def verify(doc):
    require(doc["target_sha256"] == NODE_SHA256, "target digest")
    require(file_sha256(NODE_PATH) == NODE_SHA256, "live target #115 digest")
    require(doc["inventory_sha256"] == file_sha256(INV_PATH), "inventory digest")
    require(doc["rr03_status"] == "open", "RR-03 must remain honestly open while z_vendor gaps remain")
    s = doc["summary"]
    require(s["z_vendor_total"] == 131, "131 target z_vendor crates")
    require(
        s["in_hl_node_lock"] + s["vendored_in_src_only"] + s["open_not_in_src"] == s["z_vendor_total"],
        "z_vendor partition sum",
    )
    require(len(doc["z_vendor_crates"]) == 131, "z_vendor record count")
    require(s["hl_node_lock_external_sources"] == 0, "hl-node lock external sources")
    require(s["top_level_src_locks_with_external_sources"] == 0, "src locks external sources")
    require(s["dt_needed_target_total"] == 7 and len(doc["dt_needed"]) == 7, "7 DT_NEEDED libs")
    require(s["dt_needed_in_current_hl_node"] == 7 and s["dt_needed_missing_from_hl_node"] == 0, "7/7 hl-node DT_NEEDED parity")
    require(s["verneed_target_total"] == 53, "53 VERNEED entries")
    require(s["verneed_satisfied_on_ubuntu2404"] == 53, "53/53 VERNEED satisfied")

    # Live lock check: hl-node Cargo.lock stays offline and links both RocksDB and OpenSSL/native-tls
    hl_pkgs, hl_external = parse_lock_packages(HL_LOCK)
    require(len(hl_external) == 0, "live hl-node Cargo.lock has external sources")
    live_linked = hl_node_expected_dt_needed(hl_pkgs)
    require(len(live_linked) == 7, f"live hl-node Cargo.lock missing DT_NEEDED providers: {live_linked}")

    needed_live, verneed_live = parse_elf_dynamic(NODE_PATH)
    require([r["soname"] for r in doc["dt_needed"]] == needed_live, "live DT_NEEDED match")
    by_lib_tag_live, unver_live = parse_elf_dynamic_symbols_python(NODE_PATH)
    for r in doc["dt_needed"]:
        require(r["verneed_tags"] == verneed_live.get(r["soname"], []), "live VERNEED match for " + r["soname"])
        require(r["in_current_hl_node_dt_needed"] is True, "hl-node must link " + r["soname"])
        live_lib_syms = sum(len(v) for v in by_lib_tag_live.get(r["soname"], {}).values())
        require(r["imported_symbol_count"] == live_lib_syms, "live imported symbol count for " + r["soname"])

    dsc = doc["dynamic_symbol_closure"]
    live_ver_total = sum(len(v) for tags in by_lib_tag_live.values() for v in tags.values())
    require(dsc["versioned_und_symbols"] == live_ver_total, "live versioned UND symbol count")
    require(dsc["unversioned_und_symbols"] == len(unver_live), "live unversioned UND symbol count")
    require(dsc["total_und_symbols"] == live_ver_total + len(unver_live), "live total UND symbol count")
    require(dsc["unversioned_symbols"] == unver_live, "live unversioned symbol list")
    require(
        dsc["openssl_libssl_symbols"] == by_lib_tag_live.get("libssl.so.3", {}).get("OPENSSL_3.0.0", []),
        "live libssl.so.3 OPENSSL_3.0.0 symbols",
    )
    require(
        dsc["openssl_libcrypto_symbols"] == by_lib_tag_live.get("libcrypto.so.3", {}).get("OPENSSL_3.0.0", []),
        "live libcrypto.so.3 OPENSSL_3.0.0 symbols",
    )

    # Static native C/C++/asm closure & permissive license checks
    statics = doc["static_native_libraries"]
    require(len(statics) == 11 and s["static_native_libraries_total"] == 11, "11 static native libraries")
    for entry in statics:
        require(entry["crate_license"] in PERMISSIVE_NATIVE_LICENSES, f"non-permissive crate license: {entry['crate']}")
        require(
            entry["upstream_c_license"] in PERMISSIVE_NATIVE_LICENSES,
            f"non-permissive upstream C/C++ license: {entry['crate']}",
        )
        require(len(entry["evidence_packets"]) >= 1, f"missing evidence packets for {entry['crate']}")
        for ep in entry["evidence_packets"]:
            require((ROOT / ep).is_dir(), f"missing evidence packet dir {ep}")

    if "rebuilt_hl_node_elf_verification" in doc:
        rb = doc["rebuilt_hl_node_elf_verification"]
        require(rb["dt_needed_set_equals_target"] is True, "rebuilt hl-node DT_NEEDED equality")
        require(rb["verneed_strict_subset_of_target"] is True, "rebuilt hl-node VERNEED subset")
        require(set(rb["dt_needed"]) == set(needed_live), "rebuilt hl-node DT_NEEDED set matches live #115")

    return s


def self_test(doc):
    verify(doc)
    controls = 0
    for mut in (
        lambda d: d.__setitem__("rr03_status", "approved"),
        lambda d: d.__setitem__("target_sha256", "0" * 64),
        lambda d: d["z_vendor_crates"].pop(),
        lambda d: d["summary"].__setitem__("hl_node_lock_external_sources", 1),
        lambda d: d["dt_needed"].pop(),
        lambda d: d["dt_needed"][0]["verneed_tags"].__setitem__(0, "GLIBCXX_9.9.9"),
        lambda d: d["summary"].__setitem__("dt_needed_in_current_hl_node", 5),
        lambda d: d["dynamic_symbol_closure"].__setitem__("total_und_symbols", 507),
        lambda d: d["static_native_libraries"].pop(),
        lambda d: d["static_native_libraries"][0].__setitem__("upstream_c_license", "GPL-3.0-only"),
    ):
        bad = copy.deepcopy(doc)
        mut(bad)
        try:
            verify(bad)
        except ValueError:
            controls += 1
        else:
            raise AssertionError("negative control was not rejected")
    return controls


def main(argv):
    hl_bin = None
    if "--hl-node-bin" in argv:
        idx = argv.index("--hl-node-bin")
        hl_bin = Path(argv[idx + 1])
    if "--write" in argv:
        doc = build_audit(hl_node_bin=hl_bin)
        AUDIT_PATH.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
        print("wrote", AUDIT_PATH)
    doc = json.loads(AUDIT_PATH.read_text())
    s = verify(doc)
    if hl_bin is not None and "--write" not in argv:
        needed_live, verneed_live = parse_elf_dynamic(NODE_PATH)
        rb = verify_rebuilt_hl_node_elf(hl_bin, needed_live, verneed_live)
        print("verified rebuilt hl-node ELF:", json.dumps(rb["dt_needed"], sort_keys=True))
    if "--self-test" in argv:
        c = self_test(doc)
        print(f"self-test passed: {c}/10 negative controls rejected")
    print("verified summary:", json.dumps(s, indent=2, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])
