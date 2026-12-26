"""Checker for the RE-001-register-encryption-builtins-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-register-encryption-builtins-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run; every
excerpt instruction byte-for-byte against the raw binary (objdump
splits a few long instructions across two lines; the parser
accumulates those continuations); spot instructions byte-for-byte
against a fresh objdump run and the raw binary (three random ones
among them, seed 115: 0x5ff82ff, 0x5ff73c7, 0x5ffbd79); the FDE
ranges in frames.txt against a fresh frame dump; the relocation
set against a fresh relocation dump (the four vtables, their
typeinfos and the manager typeinfos); the string literals against
the raw binary; census consistency (callers.tsv against a fresh
census run: every pinned routine's direct calls, tail jumps, lea
references, stored qwords and RELATIVE addends, and the
callers.tsv caller function against the smallest enclosing FDE
range from a fresh frame dump); the semantic records
(re-deriving the census entries, the relocation rows, the caller
lists, the vtable map, the typeinfo names, the excerpt needles
and the model behaviour); and the model tests in
tests/test_register_encryption_builtins_115.py.
Prints ALL CHECKS PASSED on success, else raises.
"""

import hashlib
import importlib.util
import json
import random
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "work" / "hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = [
    ("host-5ff88c0.objdump.txt", 0x5FF88C0, 0x5FF9C50),
    ("host-cold-5ff844a.objdump.txt", 0x5FF844A, 0x5FF88B7),
    ("thunk-5ff9c50.objdump.txt", 0x5FF9C50, 0x5FF9C59),
    ("string-ctor-5ff0300.objdump.txt", 0x5FF0300, 0x5FF03E3),
    ("string-range-5fefd80.objdump.txt", 0x5FEFD80, 0x5FEFE23),
    ("vec-grow-5ff7420.objdump.txt", 0x5FF7420, 0x5FF7811),
    ("register-5ff8260.objdump.txt", 0x5FF8260, 0x5FF8449),
    ("mgr-e_-5fefa50.objdump.txt", 0x5FEFA50, 0x5FEFA7D),
    ("mgr-e0-5fefa80.objdump.txt", 0x5FEFA80, 0x5FEFAAD),
    ("mgr-cipher-5fefab0.objdump.txt", 0x5FEFAB0, 0x5FEFADD),
    ("invoke-e0-5ff6a00.objdump.txt", 0x5FF6A00, 0x5FF6C70),
    ("invoke-e_-5ff6d60.objdump.txt", 0x5FF6D60, 0x5FF70A7),
    ("invoke-cipher-5ff7120.objdump.txt", 0x5FF7120, 0x5FF7419),
    ("fe-enc-d2-5fefbc0.objdump.txt", 0x5FEFBC0, 0x5FEFC02),
    ("fe-enc-d0-5ff0060.objdump.txt", 0x5FF0060, 0x5FF00AA),
    ("fe-enc-matches-5fefca0.objdump.txt", 0x5FEFCA0, 0x5FEFCAE),
    ("fe-enc-accessor-5fefcb0.objdump.txt", 0x5FEFCB0, 0x5FEFCBE),
    ("fe-cipher-d2-5fefb70.objdump.txt", 0x5FEFB70, 0x5FEFBB2),
    ("fe-cipher-d0-5ff0010.objdump.txt", 0x5FF0010, 0x5FF005A),
    ("fe-cipher-matches-5fefc80.objdump.txt", 0x5FEFC80, 0x5FEFC8E),
    ("fe-cipher-accessor-5fefc90.objdump.txt", 0x5FEFC90, 0x5FEFC9E),
    ("libcb-dispose-5ff7900.objdump.txt", 0x5FF7900, 0x5FF7952),
    ("endswith-61d1390.objdump.txt", 0x61D1390, 0x61D13DB),
    ("cipher-jmp-61d1ef0.objdump.txt", 0x61D1EF0, 0x61D1EF9),
    ("once-a-5ffa710.objdump.txt", 0x5FFA710, 0x5FFAAD9),
    ("once-b-5ffba10.objdump.txt", 0x5FFBA10, 0x5FFBDD9),
]

# The three seeded random gate spots (seed 115) among the excerpt
# instruction addresses.
SPOTS = [0x5FF82FF, 0x5FF73C7, 0x5FFBD79]

TEXT_OFF = 0x1418300
TEXT_VA = 0x1419300
TEXT_SZ = 0x4FD7700


def load_segments():
    """PT_LOAD segments as (vaddr, offset, filesz), from readelf."""
    out = subprocess.run(
        ["readelf", "-l", "-W", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    segs = []
    for line in out.splitlines():
        m = re.match(
            r"\s*LOAD\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+"
            r"0x([0-9a-f]+)\s+0x([0-9a-f]+)", line)
        if m:
            segs.append((int(m.group(2), 16), int(m.group(1), 16),
                         int(m.group(4), 16)))
    return segs


SEGMENTS = load_segments()


def vaddr_to_offset(addr):
    for vaddr, offset, filesz in SEGMENTS:
        if vaddr <= addr < vaddr + filesz:
            return offset + (addr - vaddr)
    fail("address 0x%x not in any LOAD segment" % addr)


def fail(msg):
    raise SystemExit("FAIL: " + msg)


def objdump(start, stop):
    return subprocess.run(
        ["objdump", "-d",
         "--start-address=%#x" % start,
         "--stop-address=%#x" % stop,
         "work/hl-node-115.bin"],
        cwd=ROOT, capture_output=True, text=True, check=True).stdout


def parse_instructions(text):
    """Yield (addr, bytes) for every instruction in objdump text,
    accumulating continuation lines."""
    current = None
    for line in text.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} )+)", line)
        if m:
            if current is not None:
                yield current
            current = (int(m.group(1), 16),
                       bytes.fromhex(m.group(2).replace(" ", "")))
            continue
        m = re.match(r"^\s+((?:[0-9a-f]{2} )+)", line)
        if m and current is not None:
            current = (current[0],
                       current[1] + bytes.fromhex(m.group(1).replace(" ", "")))
    if current is not None:
        yield current


EXPECTED_FRAMES_EXACT = ['0x5ff88c0..0x5ff9c50\tFDE', '0x5ff844a..0x5ff88b7\tFDE', '0x5ff9c50..0x5ff9c59\tFDE', '0x5ff0300..0x5ff03e3\tFDE', '0x5fefd80..0x5fefe23\tFDE', '0x5ff7420..0x5ff7811\tFDE', '0x5ff8260..0x5ff8449\tFDE', '0x5fefa50..0x5fefa7d\tFDE', '0x5fefa80..0x5fefaad\tFDE', '0x5fefab0..0x5fefadd\tFDE', '0x5ff6a00..0x5ff6c70\tFDE', '0x5ff6d60..0x5ff70a7\tFDE', '0x5ff7120..0x5ff7419\tFDE', '0x5fefbc0..0x5fefc02\tFDE', '0x5ff0060..0x5ff00aa\tFDE', '0x5fefca0..0x5fefcae\tFDE', '0x5fefcb0..0x5fefcbe\tFDE', '0x5fefb70..0x5fefbb2\tFDE', '0x5ff0010..0x5ff005a\tFDE', '0x5fefc80..0x5fefc8e\tFDE', '0x5fefc90..0x5fefc9e\tFDE', '0x5ff7900..0x5ff7952\tFDE', '0x61d1390..0x61d13db\tFDE', '0x61d1ef0..0x61d1ef9\tFDE', '0x5ffa710..0x5ffaad9\tFDE', '0x5ffba10..0x5ffbdd9\tFDE']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RELOCATIONS_EXACT = ['0x64d8ec0\tPatternEntry vtable header offset_to_top\tnone', '0x64d8ec8\tPatternEntry vtable header typeinfo\t0x64d8e90', '0x64d8ed0\tPatternEntry vtable slot 0 D2\t0x5ff2030', '0x64d8ed8\tPatternEntry vtable slot 1 D0\t0x5ff2150', '0x64d8ee0\tPatternEntry vtable slot 2 Matches\t0x61f8670', '0x64d8ee8\tPatternEntry vtable slot 3 accessor\t0x61f8120', '0x64d0080\tFactoryEntry-EncProvider vtable header offset_to_top\tnone', '0x64d0088\tFactoryEntry-EncProvider vtable header typeinfo\t0x64cf788', '0x64d0090\tFactoryEntry-EncProvider vtable slot 0 D2\t0x5fefbc0', '0x64d0098\tFactoryEntry-EncProvider vtable slot 1 D0\t0x5ff0060', '0x64d00a0\tFactoryEntry-EncProvider vtable slot 2 Matches\t0x5fefca0', '0x64d00a8\tFactoryEntry-EncProvider vtable slot 3 accessor\t0x5fefcb0', '0x64d00b0\tFactoryEntry-BlockCipher vtable header offset_to_top\tnone', '0x64d00b8\tFactoryEntry-BlockCipher vtable header typeinfo\t0x64cf7a0', '0x64d00c0\tFactoryEntry-BlockCipher vtable slot 0 D2\t0x5fefb70', '0x64d00c8\tFactoryEntry-BlockCipher vtable slot 1 D0\t0x5ff0010', '0x64d00d0\tFactoryEntry-BlockCipher vtable slot 2 Matches\t0x5fefc80', '0x64d00d8\tFactoryEntry-BlockCipher vtable slot 3 accessor\t0x5fefc90', '0x64d00e0\tLibCB-ObjectLibrary vtable header offset_to_top\tnone', '0x64d00e8\tLibCB-ObjectLibrary vtable header typeinfo\t0x64cf808', '0x64d00f0\tLibCB-ObjectLibrary vtable slot 0 D2\t0x5fefc70', '0x64d00f8\tLibCB-ObjectLibrary vtable slot 1 D0\t0x5fefd00', '0x64d0100\tLibCB-ObjectLibrary vtable slot 2 _M_dispose\t0x5ff7900', '0x64d0108\tLibCB-ObjectLibrary vtable slot 3 _M_destroy\t0x5fefd50', '0x64d0110\tLibCB-ObjectLibrary vtable slot 4 _M_get_deleter\t0x5feff70', '0x64d8e98\tPatternEntry typeinfo name pointer\t0x97fbe0', '0x64d8e90\tPatternEntry typeinfo vtable pointer\tnone', '0x64cf7c0\tmanager E_ typeinfo name pointer\t0x973640', '0x64cf7d0\tmanager E0 typeinfo name pointer\t0x973720', '0x64cf7e0\tmanager Cipher typeinfo name pointer\t0x973800', '0x64cf7f0\tmanager AsCustomSharedPtr typeinfo name pointer\t0x9738c0', '0x64d8e90\ttypeinfo name\tN7rocksdb13ObjectLibrary12PatternEntryE', '0x64cf788\ttypeinfo name\tN7rocksdb13ObjectLibrary12FactoryEntryINS_18EncryptionProviderEEE', '0x64cf7a0\ttypeinfo name\tN7rocksdb13ObjectLibrary12FactoryEntryINS_11BlockCipherEEE', '0x64cf808\ttypeinfo name\tSt23_Sp_counted_ptr_inplaceIN7rocksdb13ObjectLibraryESaIvELN9__gnu_cxx12_Lock_policyE2EE', '0x64cf7b8\ttypeinfo name\t*ZZN7rocksdb12_GLOBAL__N_1L26RegisterEncryptionBuiltinsEvENKUlvE_clEvEUlRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPSt10unique_ptrINS_18EncryptionProviderESt14default_deleteISB_EEPS7_E_', '0x64cf7c8\ttypeinfo name\t*ZZN7rocksdb12_GLOBAL__N_1L26RegisterEncryptionBuiltinsEvENKUlvE_clEvEUlRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPSt10unique_ptrINS_18EncryptionProviderESt14default_deleteISB_EEPS7_E0_', '0x64cf7d8\ttypeinfo name\t*ZZN7rocksdb12_GLOBAL__N_1L26RegisterEncryptionBuiltinsEvENKUlvE_clEvEUlRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPSt10unique_ptrINS_11BlockCipherESt14default_deleteISB_EEPS7_E_', '0x64cf7e8\ttypeinfo name\tZN7rocksdb14OptionTypeInfo17AsCustomSharedPtrINS_18EncryptionProviderEEES0_iNS_22OptionVerificationTypeENS_15OptionTypeFlagsEEUlRKNS_13ConfigOptionsERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEESF_PvE_']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

EXPECTED_CALLERS_EXACT = ['routine\tkind\tsite\tenclosing_fde', '0x5fd17c0\tcall\t0x5fd2350\t0x5fd20d0..0x5fd241d', '0x5fd17c0\tcall\t0x5fd2688\t0x5fd24c0..0x5fd2748', '0x5fd17c0\tcall\t0x5febd28\t0x5febad0..0x5febde8', '0x5fd17c0\tcall\t0x5ff83c6\t0x5ff8260..0x5ff8449', '0x5fd17c0\tcall\t0x6005f68\t0x6005aa0..0x60061b1', '0x5fd17c0\tcall\t0x6075f30\t0x6075bc0..0x6075ff5', '0x5fd17c0\tcall\t0x6093e18\t0x6093a40..0x6093ee9', '0x5fd17c0\tcall\t0x6137c38\t0x6137810..0x6137d58', '0x5fd17c0\tcall\t0x6138798\t0x6137fe0..0x61389e4', '0x5fd17c0\tcall\t0x613c256\t0x613bfd0..0x613c319', '0x5fd17c0\tcall\t0x6194f48\t0x6194a70..0x6195068', '0x5fd17c0\tcall\t0x6196628\t0x6195290..0x619686d', '0x5fd17c0\tcall\t0x61a5a38\t0x61a57e0..0x61a5af8', '0x5fd17c0\tcall\t0x61c0fa8\t0x61c0d50..0x61c1068', '0x5fd17c0\tcall\t0x61cba58\t0x61cb5a0..0x61cbb78', '0x5fd17c0\tcall\t0x61cce0b\t0x61cbd50..0x61ccf77', '0x5fd17c0\tcall\t0x61cdc68\t0x61cd890..0x61cdd39', '0x5fd17c0\tcall\t0x61e8318\t0x61e7f30..0x61e83e9', '0x5fd17c0\tcall\t0x61f1328\t0x61f0e70..0x61f1448', '0x5fd17c0\tcall\t0x61fc498\t0x61fc0c0..0x61fc569', '0x5fd17c0\tcall\t0x6208917\t0x6208290..0x6208afa', '0x5fd17c0\tcall\t0x6208990\t0x6208290..0x6208afa', '0x5fd1da0\tcall\t0x5fd22b4\t0x5fd20d0..0x5fd241d', '0x5fd1da0\tcall\t0x5fd2618\t0x5fd24c0..0x5fd2748', '0x5fd1da0\tcall\t0x5febc61\t0x5febad0..0x5febde8', '0x5fd1da0\tcall\t0x5ff82fa\t0x5ff8260..0x5ff8449', '0x5fd1da0\tcall\t0x6005e79\t0x6005aa0..0x60061b1', '0x5fd1da0\tcall\t0x6075e13\t0x6075bc0..0x6075ff5', '0x5fd1da0\tcall\t0x6093cf9\t0x6093a40..0x6093ee9', '0x5fd1da0\tcall\t0x6137b87\t0x6137810..0x6137d58', '0x5fd1da0\tcall\t0x613818f\t0x6137fe0..0x61389e4', '0x5fd1da0\tcall\t0x613c18f\t0x613bfd0..0x613c319', '0x5fd1da0\tcall\t0x6194e60\t0x6194a70..0x6195068', '0x5fd1da0\tcall\t0x6196324\t0x6195290..0x619686d', '0x5fd1da0\tcall\t0x61a596f\t0x61a57e0..0x61a5af8', '0x5fd1da0\tcall\t0x61c0ee1\t0x61c0d50..0x61c1068', '0x5fd1da0\tcall\t0x61cb96e\t0x61cb5a0..0x61cbb78', '0x5fd1da0\tcall\t0x61cbfa3\t0x61cbd50..0x61ccf77', '0x5fd1da0\tcall\t0x61cdb49\t0x61cd890..0x61cdd39', '0x5fd1da0\tcall\t0x61e81fa\t0x61e7f30..0x61e83e9', '0x5fd1da0\tcall\t0x61f123e\t0x61f0e70..0x61f1448', '0x5fd1da0\tcall\t0x61fc377\t0x61fc0c0..0x61fc569', '0x5fd1da0\tcall\t0x62084bb\t0x6208290..0x6208afa', '0x5fd1da0\tcall\t0x620886f\t0x6208290..0x6208afa', '0x5fefa50\tlea\t0x5ff8aa7\t0x5ff88c0..0x5ff9c50', '0x5fefa80\tlea\t0x5ff90fd\t0x5ff88c0..0x5ff9c50', '0x5fefab0\tlea\t0x5ff92bf\t0x5ff88c0..0x5ff9c50', '0x5fefb70\treloc\t0x64d00c0\t-', '0x5fefbc0\treloc\t0x64d0090\t-', '0x5fefc80\treloc\t0x64d00d0\t-', '0x5fefc90\treloc\t0x64d00d8\t-', '0x5fefca0\treloc\t0x64d00a0\t-', '0x5fefcb0\treloc\t0x64d00a8\t-', '0x5fefd80\tcall\t0x5ff74b6\t0x5ff7420..0x5ff7811', '0x5fefd80\tcall\t0x5ff8b18\t0x5ff88c0..0x5ff9c50', '0x5fefd80\tcall\t0x5ff8bc7\t0x5ff88c0..0x5ff9c50', '0x5fefd80\tcall\t0x5ff8c94\t0x5ff88c0..0x5ff9c50', '0x5fefd80\tcall\t0x5ff91d3\t0x5ff88c0..0x5ff9c50', '0x5fefd80\tcall\t0x5ff931b\t0x5ff88c0..0x5ff9c50', '0x5fefd80\tcall\t0x5ff93bf\t0x5ff88c0..0x5ff9c50', '0x5fefd80\tcall\t0x5ff9492\t0x5ff88c0..0x5ff9c50', '0x5ff0010\treloc\t0x64d00c8\t-', '0x5ff0060\treloc\t0x64d0098\t-', '0x5ff0300\tcall\t0x5ff113b\t0x5ff1030..0x5ff1318', '0x5ff0300\tcall\t0x5ff6e3c\t0x5ff6d60..0x5ff70a7', '0x5ff0300\tcall\t0x5ff7362\t0x5ff7120..0x5ff7419', '0x5ff0300\tcall\t0x5ff7dbf\t0x5ff7c90..0x5ff8256', '0x5ff0300\tcall\t0x5ff7e6a\t0x5ff7c90..0x5ff8256', '0x5ff0300\tcall\t0x5ff810b\t0x5ff7c90..0x5ff8256', '0x5ff0300\tcall\t0x5ff8918\t0x5ff88c0..0x5ff9c50', '0x5ff0300\tcall\t0x5ff8ae3\t0x5ff88c0..0x5ff9c50', '0x5ff0300\tcall\t0x5ff8b84\t0x5ff88c0..0x5ff9c50', '0x5ff0300\tcall\t0x5ff912e\t0x5ff88c0..0x5ff9c50', '0x5ff0300\tcall\t0x5ff92f0\t0x5ff88c0..0x5ff9c50', '0x5ff0300\tcall\t0x5ff937c\t0x5ff88c0..0x5ff9c50', '0x5ff0300\tcall\t0x5ffa1d4\t0x5ff9fe0..0x5ffa674', '0x5ff0300\tcall\t0x5ffa32a\t0x5ff9fe0..0x5ffa674', '0x5ff0300\tcall\t0x5ffa411\t0x5ff9fe0..0x5ffa674', '0x5ff0300\tcall\t0x5ffacd9\t0x5ffabd0..0x5ffae04', '0x5ff0300\tcall\t0x5ffad7c\t0x5ffabd0..0x5ffae04', '0x5ff0300\tcall\t0x5ffb4d4\t0x5ffb250..0x5ffb981', '0x5ff0300\tcall\t0x5ffb63a\t0x5ffb250..0x5ffb981', '0x5ff0300\tcall\t0x5ffb719\t0x5ffb250..0x5ffb981', '0x5ff2030\tcall\t0x5ff859f\t0x5ff844a..0x5ff88b7', '0x5ff2030\tcall\t0x5ff860f\t0x5ff844a..0x5ff88b7', '0x5ff2030\tcall\t0x60061d5\t0x60061b1..0x60063e4', '0x5ff2030\tcall\t0x6006d38\t0x60063f0..0x6006fce', '0x5ff2030\tcall\t0x6134b1f\t0x6134aae..0x6134bd2', '0x5ff2030\tcall\t0x6134fc4\t0x6134be0..0x61350ab', '0x5ff2030\tcall\t0x6137d6e\t0x6137d58..0x6137fdd', '0x5ff2030\tcall\t0x6137dbb\t0x6137d58..0x6137fdd', '0x5ff2030\tcall\t0x6137de4\t0x6137d58..0x6137fdd', '0x5ff2030\tcall\t0x6137e29\t0x6137d58..0x6137fdd', '0x5ff2030\tcall\t0x6137e5c\t0x6137d58..0x6137fdd', '0x5ff2030\tcall\t0x6137f46\t0x6137d58..0x6137fdd', '0x5ff2030\tcall\t0x6137f6e\t0x6137d58..0x6137fdd', '0x5ff2030\tcall\t0x6137f96\t0x6137d58..0x6137fdd', '0x5ff2030\tcall\t0x613826f\t0x6137fe0..0x61389e4', '0x5ff2030\tcall\t0x613836e\t0x6137fe0..0x61389e4', '0x5ff2030\tcall\t0x6138468\t0x6137fe0..0x61389e4', '0x5ff2030\tcall\t0x61384f3\t0x6137fe0..0x61389e4', '0x5ff2030\tcall\t0x6138603\t0x6137fe0..0x61389e4', '0x5ff2030\tcall\t0x613866a\t0x6137fe0..0x61389e4', '0x5ff2030\tcall\t0x61386d1\t0x6137fe0..0x61389e4', '0x5ff2030\tcall\t0x6138738\t0x6137fe0..0x61389e4', '0x5ff2030\tcall\t0x619506d\t0x6195068..0x6195289', '0x5ff2030\tcall\t0x61950cf\t0x6195068..0x6195289', '0x5ff2030\tcall\t0x6195168\t0x6195068..0x6195289', '0x5ff2030\tcall\t0x61951e1\t0x6195068..0x6195289', '0x5ff2030\tcall\t0x6195222\t0x6195068..0x6195289', '0x5ff2030\tcall\t0x619523b\t0x6195068..0x6195289', '0x5ff2030\tcall\t0x619524a\t0x6195068..0x6195289', '0x5ff2030\tcall\t0x61cbbee\t0x61cbb78..0x61cbd4e', '0x5ff2030\tcall\t0x61cbc6c\t0x61cbb78..0x61cbd4e', '0x5ff2030\tcall\t0x61cbcb0\t0x61cbb78..0x61cbd4e', '0x5ff2030\tcall\t0x61cbcf9\t0x61cbb78..0x61cbd4e', '0x5ff2030\tcall\t0x61f1458\t0x61f1448..0x61f1723', '0x5ff2030\tcall\t0x61f14b5\t0x61f1448..0x61f1723', '0x5ff2030\tcall\t0x61f1512\t0x61f1448..0x61f1723', '0x5ff2030\tcall\t0x61f156b\t0x61f1448..0x61f1723', '0x5ff2030\tcall\t0x61f15c3\t0x61f1448..0x61f1723', '0x5ff2030\tcall\t0x61f1620\t0x61f1448..0x61f1723', '0x5ff2030\tcall\t0x61f1669\t0x61f1448..0x61f1723', '0x5ff2030\tcall\t0x61f16c1\t0x61f1448..0x61f1723', '0x5ff2030\treloc\t0x64d8ed0\t-', '0x5ff2150\treloc\t0x64d8ed8\t-', '0x5ff6a00\tlea\t0x5ff90f6\t0x5ff88c0..0x5ff9c50', '0x5ff6d60\tlea\t0x5ff8aa0\t0x5ff88c0..0x5ff9c50', '0x5ff7120\tlea\t0x5ff92b8\t0x5ff88c0..0x5ff9c50', '0x5ff7420\tcall\t0x5ff99bb\t0x5ff88c0..0x5ff9c50', '0x5ff7420\tcall\t0x5ff9a05\t0x5ff88c0..0x5ff9c50', '0x5ff7420\tcall\t0x6006dff\t0x60063f0..0x6006fce', '0x5ff7420\tcall\t0x6134d05\t0x6134be0..0x61350ab', '0x5ff7420\tcall\t0x61387fb\t0x6137fe0..0x61389e4', '0x5ff7420\tcall\t0x613881b\t0x6137fe0..0x61389e4', '0x5ff7420\tcall\t0x613883b\t0x6137fe0..0x61389e4', '0x5ff7420\tcall\t0x619666a\t0x6195290..0x619686d', '0x5ff7420\tcall\t0x6196692\t0x6195290..0x619686d', '0x5ff7420\tcall\t0x61966ba\t0x6195290..0x619686d', '0x5ff7420\tcall\t0x61966e2\t0x6195290..0x619686d', '0x5ff7420\tjmp\t0x61c9d4d\t0x61c9c60..0x61c9d68', '0x5ff7900\treloc\t0x64d0100\t-', '0x5ff8260\tcall\t0x5ff8fc4\t0x5ff88c0..0x5ff9c50', '0x5ff8260\tcall\t0x5ff9266\t0x5ff88c0..0x5ff9c50', '0x5ff8260\tcall\t0x5ff9791\t0x5ff88c0..0x5ff9c50', '0x5ff8260\tcall\t0x620868a\t0x6208290..0x6208afa', '0x5ff844a\tjmp\t0x5ff9ab3\t0x5ff88c0..0x5ff9c50', '0x5ff88c0\tjmp\t0x5ff9c54\t0x5ff9c50..0x5ff9c59', '0x5ff9c50\tlea\t0x5ffa77f\t0x5ffa710..0x5ffaad9', '0x5ff9c50\tlea\t0x5ffba7f\t0x5ffba10..0x5ffbdd9', '0x5ffa710\tcall\t0x5ffad95\t0x5ffabd0..0x5ffae04', '0x5ffa710\tcall\t0x5ffae40\t0x5ffae10..0x5ffaea1', '0x5ffba10\tcall\t0x5ffbe10\t0x5ffbde0..0x5ffbe71', '0x61d1390\tcall\t0x5fcdc95\t0x5fcdae0..0x5fcdf63', '0x61d1390\tcall\t0x5fe6bac\t0x5fe6910..0x5fe707e', '0x61d1390\tcall\t0x5ff6db6\t0x5ff6d60..0x5ff70a7', '0x61d1390\tcall\t0x609a8e2\t0x609a740..0x609b6f3', '0x61d1390\tcall\t0x609acbb\t0x609a740..0x609b6f3', '0x61d1390\tcall\t0x60bc545\t0x60bc4e0..0x60bcdd8', '0x61d1390\tcall\t0x60bfe15\t0x60bfda0..0x60c057f', '0x61d1390\tcall\t0x60c1e5d\t0x60c1d50..0x60c26d5', '0x61d1ef0\tcall\t0x5d3ff92\t0x5d3fc70..0x5d400ee', '0x61d1ef0\tcall\t0x5ff71ba\t0x5ff7120..0x5ff7419', '0x61d1ef0\tcall\t0x60bf3ef\t0x60bedc0..0x60bf5bc', '0x61d1ef0\tcall\t0x6193253\t0x61931b0..0x6193366', '0x61d1ef0\tcall\t0x6193433\t0x6193390..0x6193559', '0x61d1ef0\tcall\t0x6193652\t0x61935b0..0x6193791', '0x61d1ef0\tcall\t0x6193882\t0x61937e0..0x61939c1', '0x61d1ef0\tcall\t0x61c8e14\t0x61c8da0..0x61c8eff', '0x61d1ef0\tcall\t0x61c8fc4\t0x61c8f30..0x61c90ac', '0x61d1ef0\tcall\t0x61c99c4\t0x61c9950..0x61c9aaf', '0x61d1ef0\tcall\t0x61c9b74\t0x61c9ae0..0x61c9c5c', '0x61d1ef0\tcall\t0x61f9d43\t0x61f9d30..0x61f9d6a', '0x61d1ef0\tcall\t0x61f9d83\t0x61f9d70..0x61f9daa', '0x61f8120\treloc\t0x64d8ee8\t-', '0x61f8670\treloc\t0x64d8ee0\t-', '0x61f92b0\tcall\t0x5ff88fc\t0x5ff88c0..0x5ff9c50', '0x61f92b0\tcall\t0x61f9420\t0x61f9400..0x61f963e', '0x61f92b0\tcall\t0x6206a3d\t0x62069f0..0x6206d29']

def callers_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_EXACT else 'callers.tsv'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if frames_exact_mismatch((_packet / 'frames.txt').read_text().splitlines()):
        raise SystemExit('frames.txt exact mismatch')
    if relocations_exact_mismatch((_packet / 'relocations.txt').read_text().splitlines()):
        raise SystemExit('relocations.txt exact mismatch')
    if callers_exact_mismatch((_packet / 'callers.tsv').read_text().splitlines()):
        raise SystemExit('callers.tsv exact mismatch')

def main():
    _exact_packet_check()
    data = BINARY.read_bytes()

    # 1. Binary digest.
    if hashlib.sha256(data).hexdigest() != DIGEST:
        fail("binary digest mismatch")
    print("digest ok")

    # 2. Manifest.
    manifest = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    listed = {}
    for line in manifest:
        digest, _, name = line.partition("  ")
        listed[name] = digest
    actual = {}
    for path in sorted(PACKET.rglob("*")):
        if not path.is_file() or path.name == "MANIFEST.sha256":
            continue
        rel = str(path.relative_to(PACKET))
        actual[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    if listed != actual:
        fail("manifest mismatch: listed=%s actual=%s" % (sorted(listed), sorted(actual)))
    print("manifest ok (%d files)" % len(actual))

    # 3. Excerpt regeneration byte-for-byte.
    for name, start, stop in WINDOWS:
        fresh = objdump(start, stop)
        committed = (PACKET / "excerpts" / name).read_text()
        if fresh != committed:
            fail("excerpt %s differs from fresh objdump" % name)
    print("excerpts ok (%d windows)" % len(WINDOWS))

    # 4. Every excerpt instruction byte-for-byte vs the raw binary.
    all_addrs = []
    for name, start, stop in WINDOWS:
        text = (PACKET / "excerpts" / name).read_text()
        for addr, insn in parse_instructions(text):
            off = vaddr_to_offset(addr)
            if data[off:off + len(insn)] != insn:
                fail("excerpt %s instruction at 0x%x mismatches raw binary"
                     % (name, addr))
            all_addrs.append(addr)
    print("excerpt bytes ok (%d instructions)" % len(all_addrs))

    # 5. Three seeded random gate spots vs fresh objdump + raw binary.
    spots = random.Random(115).sample(sorted(set(all_addrs)), 3)
    if spots != SPOTS:
        fail("seeded spots moved: %s" % [hex(s) for s in spots])
    for addr in SPOTS:
        fresh = objdump(addr, addr + 16)
        got = list(parse_instructions(fresh))
        if not got or got[0][0] != addr:
            fail("spot 0x%x not found in fresh objdump" % addr)
        off = vaddr_to_offset(addr)
        if data[off:off + len(got[0][1])] != got[0][1]:
            fail("spot 0x%x mismatches raw binary" % addr)
    print("gate spots ok (%s)" % ", ".join("0x%x" % s for s in SPOTS))

    # 6. Frames against a fresh frame dump.
    out = subprocess.run(
        ["readelf", "--debug-dump=frames", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    fdes = set()
    for m in re.finditer(
            r"FDE cie=\S+ pc=000000000([0-9a-f]+)\.\.000000000([0-9a-f]+)", out):
        fdes.add((int(m.group(1), 16), int(m.group(2), 16)))
    for line in (PACKET / "frames.txt").read_text().splitlines():
        rng, _, status = line.partition("\t")
        start, _, stop = rng.partition("..")
        have = (int(start, 16), int(stop, 16)) in fdes
        if (status == "FDE") != have:
            fail("frames.txt mismatch for %s" % rng)
    print("frames ok")

    # 7. Relocations against a fresh relocation dump.
    out = subprocess.run(
        ["readelf", "-r", "-W", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    rel = {}
    for line in out.splitlines():
        m = re.match(
            r"\s*([0-9a-f]+)\s+([0-9a-f]+)\s+(R_X86_64_RELATIVE)\s+([0-9a-f]+)",
            line)
        if m:
            rel[int(m.group(1), 16)] = int(m.group(4), 16)
    for line in (PACKET / "relocations.txt").read_text().splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            fail("relocations.txt malformed line: %r" % line)
        off, what, value = int(parts[0], 16), parts[1], parts[2]
        if what == "typeinfo name":
            continue  # checked against the name strings below
        addend = rel.get(off)
        got = ("0x%x" % addend) if isinstance(addend, int) else "none"
        if got != value:
            fail("relocation 0x%x (%s): %s != %s" % (off, what, got, value))
    print("relocations ok")

    # 8. Typeinfo names and literals against the raw binary.
    records = json.loads((PACKET / "records.json").read_text())
    for ti, name in ((0x64D8E90, "N7rocksdb13ObjectLibrary12PatternEntryE"),
                     (0x64CF788, "N7rocksdb13ObjectLibrary12FactoryEntryINS_18EncryptionProviderEEE"),
                     (0x64CF7A0, "N7rocksdb13ObjectLibrary12FactoryEntryINS_11BlockCipherEEE"),
                     (0x64CF808, "St23_Sp_counted_ptr_inplaceIN7rocksdb13ObjectLibraryESaIvELN9__gnu_cxx12_Lock_policyE2EE")):
        ptr = rel.get(ti + 8)
        end = data.find(b"\x00", ptr)
        if data[ptr:end].decode() != name:
            fail("typeinfo 0x%x name mismatch" % ti)
    for lit in records["literals"]:
        addr = int(lit["addr"], 16)
        end = data.find(b"\x00", addr)
        if data[addr:end].decode() != lit["value"]:
            fail("literal %s mismatch" % lit["addr"])
    print("typeinfos and literals ok")

    # 9. Census reproduction (callers.tsv / relocations.txt / frames.txt).
    with tempfile.TemporaryDirectory() as tmp:
        tmp_pack = Path(tmp)
        census_src = (PACKET / "census.py").read_text()
        # Run the census with its PACKET pointed at the temp dir by
        # copying the script and patching the packet path.
        tmp_script = tmp_pack / "census.py"
        tmp_script.write_text(census_src.replace(
            'PACKET = Path(__file__).resolve().parent',
            'PACKET = Path(%r)' % str(tmp_pack)).replace(
            'ROOT = PACKET.parents[2]',
            'ROOT = Path(%r)' % str(ROOT)))
        subprocess.run([sys.executable, str(tmp_script)],
                       cwd=ROOT, check=True, capture_output=True)
        for name in ("callers.tsv", "relocations.txt", "frames.txt"):
            if (tmp_pack / name).read_bytes() != (PACKET / name).read_bytes():
                fail("census reproduction mismatch for %s" % name)
    print("census ok")

    # 10. Records regeneration.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_pack = Path(tmp)
        gen_src = (PACKET / "gen_records.py").read_text()
        tmp_script = tmp_pack / "gen_records.py"
        tmp_script.write_text(gen_src.replace(
            'PACKET = Path(__file__).resolve().parent',
            'PACKET = Path(%r)' % str(tmp_pack)))
        subprocess.run([sys.executable, str(tmp_script)],
                       cwd=ROOT, check=True, capture_output=True)
        if (tmp_pack / "records.json").read_bytes() != (PACKET / "records.json").read_bytes():
            fail("records.json regeneration mismatch")
    # Records cross-checks: the three entries, the vtable map, the
    # caller lists, and the excerpt needles.
    entries = records["entries"]
    if [(e["name"], e["pattern"], e["creator"]) for e in entries] != [
            ("EncryptionProvider", "CTR", "E_"),
            ("EncryptionProvider", "1://test", "E0"),
            ("BlockCipher", "ROT13", "Cipher")]:
        fail("records entries mismatch")
    if [e["elements"] for e in entries] != [
            [{"string": "://test", "mode": 2}], [], [{"string": ":", "mode": 3}]]:
        fail("records elements mismatch")
    vmap = {
        0x64D8ED0: [0x5FF2030, 0x5FF2150, 0x61F8670, 0x61F8120],
        0x64D0090: [0x5FEFBC0, 0x5FF0060, 0x5FEFCA0, 0x5FEFCB0],
        0x64D00C0: [0x5FEFB70, 0x5FF0010, 0x5FEFC80, 0x5FEFC90],
        0x64D00F0: [0x5FEFC70, 0x5FEFD00, 0x5FF7900, 0x5FEFD50, 0x5FEFF70],
    }
    for vtab, slots in vmap.items():
        for i, slot in enumerate(slots):
            if rel.get(vtab + 8 * i) != slot:
                fail("vtable 0x%x slot %d mismatch" % (vtab, i))
    callers = (PACKET / "callers.tsv").read_text()
    for needle in ("0x5ff9c54", "0x5ffa77f", "0x5ffba7f",
                   "0x5ff8fc4", "0x5ff9266", "0x5ff9791",
                   "0x5ff99bb", "0x5ff9a05", "0x5ff6db6", "0x5ff71ba"):
        if needle not in callers:
            fail("callers.tsv missing site %s" % needle)
    for name, _, _ in WINDOWS:
        if (PACKET / "excerpts" / name).stat().st_size == 0:
            fail("empty excerpt %s" % name)
    print("records ok")

    # 11. Model behaviour + tests.
    spec = importlib.util.spec_from_file_location(
        "register_encryption_builtins_115",
        ROOT / "tools" / "register_encryption_builtins_115.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    reg = mod.register_encryption_builtins()
    if len(reg.libraries) != 1 or len(reg.find_factory("EncryptionProvider")) != 2:
        fail("model registration mismatch")
    if reg.create("EncryptionProvider", "CTR://test")["resolved_rot13_options"] is not True:
        fail("model E_ dispatch mismatch")
    if reg.create("BlockCipher", "ROT13:42")["cipher"] != "ROT13BlockCipher":
        fail("model cipher dispatch mismatch")
    result = subprocess.run(
        [sys.executable, "tests/test_register_encryption_builtins_115.py"],
        cwd=ROOT, capture_output=True, text=True)
    if result.returncode != 0:
        fail("model tests failed:\n" + result.stdout + result.stderr)
    print(result.stdout.strip())

    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
