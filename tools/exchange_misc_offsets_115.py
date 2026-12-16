#!/usr/bin/env python3
"""Bind the node #115 ExchangeMisc field offsets and the field `i` stop byte (stage 91).

Stage 90 (open PR #6098) typed Exchange field `msc` (index 58) as
`struct ExchangeMisc with 12 elements`, decoded by 0x490d9b0, and placed field
`i` at msc+0xa0 (u64) / msc+0xa8 (byte). This tool binds:

1. the map-form field switch: jump table 0x825408 maps field index 0..11 to a
   case, and each case calls one decoder and stores into fixed stack slots;
2. the 0xf8-byte output: the visitor assembles the struct at rsp+0x2e8 and
   copies 0xf8 bytes to the output (0x490f342), so each stack store at
   rsp+0x2e8+k is struct offset k; the field -> offset table below follows
   each field's slot into that buffer, with the visitor's defaults;
3. field `i`'s byte: the decoder 0x47922c0 writes 2 for msgpack nil (0xc0),
   otherwise the byte returned by its inner decode; the six simulate-panic
   sites from #6091 read box +0x39b0 (layout B +0x4520) as follows: three
   (begin A/B, 0x2bdf270) arm on `byte & 1 != 0`, three (quorum-entry builders
   A/B, 0x2c71eb0) arm on `byte == 0`; byte 2 satisfies neither test.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import read_va, fixed, frame

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-exchange-misc-offsets-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

VISITOR = 0x490d9b0
I_DECODER = 0x47922c0
JUMP_TABLE = 0x825408
NAMES = (0x90f505, b'utamousgdsogtdetcepmcsrevpvaci')
STRUCT_NAME = (0x90f523, b'struct ExchangeMisc with 12 elements')
BUCKET_GUARD = (0x93a3c8, b'BucketGuard')

# index: (name, case address, decoder, struct offset, size, type hint, default when absent)
FIELDS = {
    0: ('uta', 0x490dc51, 0x4acc0f0, 0x60, 0x20, 'Option-like, None 0x8000000000000001', 'None'),
    1: ('mou', 0x490dfde, 0x49a7790, 0x10, 0x50, 'Option-like 0x50-byte value, None 0x8000000000000000', 'None'),
    2: ('sgd', 0x490decf, 0x4d440e0, 0x00, 0x10, 'Option<f64> (tag, f64)', 'tag 0'),
    3: ('sog', 0x490df27, 0x47b2fe0, 0xb0, 0x10, 'BucketGuard (two words)', 'first word 3000'),
    4: ('tde', 0x490ddc7, 0x586a170, 0xf4, 0x01, 'bool', 'false'),
    5: ('tce', 0x490e08c, 0x586a170, 0xf5, 0x01, 'bool', 'true'),
    6: ('i', 0x490e0d0, 0x47922c0, 0xa0, 0x09, '(u64 height, byte) Option-like, None byte 2', 'byte 2'),
    7: ('mtpt', 0x490df89, None, 0xc8, 0x08, 'u64 (slot 0x64dfeb0)', '1000'),
    8: ('pmc', 0x490e1c8, 0x4e36ad0, 0xe8, 0x0c, 'dword + qword', 'dword 0xf6401a, qword 0'),
    9: ('sre', 0x490de33, 0x4af3450, 0xd0, 0x18, 'three words', 'zeros'),
    10: ('vpv', 0x490e124, 0x4b250d0, 0x80, 0x20, 'four words (Vec-like)', '{0, 4, 0, 0}'),
    11: ('aci', 0x490dd81, 0x4ff2810, 0xc0, 0x08, 'u64', '1000 when 0'),
}
UNKNOWN_CASE = 0x490de0b

FIXED = {
    0x490dc41: '488d0dc077f1fb',  # lea    rcx,[rip+0xfffffffffbf177c0] (825408)
    0x490dc79: 'e872e41b00',  # call   4acc0f0
    0x490dcb4: '48898424a8020000',  # mov    QWORD PTR [rsp+0x2a8],rax
    0x490dcbc: '4889ac24b0020000',  # mov    QWORD PTR [rsp+0x2b0],rbp
    0x490dcc4: '4c89a424b8020000',  # mov    QWORD PTR [rsp+0x2b8],r12
    0x490dccc: '4c89bc24c0020000',  # mov    QWORD PTR [rsp+0x2c0],r15
    0x490e004: 'e887970900',  # call   49a7790
    0x490e063: '48896c2460',  # mov    QWORD PTR [rsp+0x60],rbp
    0x490e068: '4889442468',  # mov    QWORD PTR [rsp+0x68],rax
    0x490e06d: '4889942400040000',  # mov    QWORD PTR [rsp+0x400],rdx
    0x490e07a: '4c89642478',  # mov    QWORD PTR [rsp+0x78],r12
    0x490e07f: '4c89bc2480000000',  # mov    QWORD PTR [rsp+0x80],r15
    0x490e049: '488dbc2488000000',  # lea    rdi,[rsp+0x88]
    0x490dee9: 'e8f2614300',  # call   4d440e0
    0x490df08: '4889842460020000',  # mov    QWORD PTR [rsp+0x260],rax
    0x490df19: 'f20f118424f8030000',  # movsd  QWORD PTR [rsp+0x3f8],xmm0
    0x490df4d: 'e88e50eaff',  # call   47b2fe0
    0x490df6c: '4889842420010000',  # mov    QWORD PTR [rsp+0x120],rax
    0x490df7c: '4889842478020000',  # mov    QWORD PTR [rsp+0x278],rax
    0x490dde0: 'e88bc3f500',  # call   586a170
    0x490ddf5: '888c24b8000000',  # mov    BYTE PTR [rsp+0xb8],cl
    0x490e0a5: 'e8c6c0f500',  # call   586a170
    0x490e0ba: '888c2418010000',  # mov    BYTE PTR [rsp+0x118],cl
    0x490e0e9: 'e8d241e8ff',  # call   47922c0
    0x490e108: '4889842408040000',  # mov    QWORD PTR [rsp+0x408],rax
    0x490e118: '88842438020000',  # mov    BYTE PTR [rsp+0x238],al
    0x490e662: 'ff154818bd01',  # call   QWORD PTR [rip+0x1bd1848] (64dfeb0)
    0x490e682: '4889ac2480020000',  # mov    QWORD PTR [rsp+0x280],rbp
    0x490e6a7: '41bfe8030000',  # mov    r15d,0x3e8
    0x490e6ad: '4c0f45bc2480020000',  # cmovne r15,QWORD PTR [rsp+0x280]
    0x490e1e1: 'e8ea885200',  # call   4e36ad0
    0x490e1ff: '89842430020000',  # mov    DWORD PTR [rsp+0x230],eax
    0x490e20e: '48898424b0000000',  # mov    QWORD PTR [rsp+0xb0],rax
    0x490de55: 'e8f6551e00',  # call   4af3450
    0x490de90: '4889842458020000',  # mov    QWORD PTR [rsp+0x258],rax
    0x490dea0: '4889942470020000',  # mov    QWORD PTR [rsp+0x270],rdx
    0x490deb0: '48898c2420020000',  # mov    QWORD PTR [rsp+0x220],rcx
    0x490e149: 'e8826f2100',  # call   4b250d0
    0x490e189: '4889ac24f0030000',  # mov    QWORD PTR [rsp+0x3f0],rbp
    0x490e199: '4c89a424e0030000',  # mov    QWORD PTR [rsp+0x3e0],r12
    0x490e1a9: '4c89bc24e8030000',  # mov    QWORD PTR [rsp+0x3e8],r15
    0x490e1b9: '4889442448',  # mov    QWORD PTR [rsp+0x48],rax
    0x490dd9b: 'e8704a6e00',  # call   4ff2810
    0x490ddba: '4889842410010000',  # mov    QWORD PTR [rsp+0x110],rax
    0x490f07d: 'b8b80b0000',  # mov    eax,0xbb8
    0x490f082: '4889842420010000',  # mov    QWORD PTR [rsp+0x120],rax
    0x490f08d: '80a424b800000001',  # and    BYTE PTR [rsp+0xb8],0x1
    0x490f0a7: 'b801000000',  # mov    eax,0x1
    0x490f0bd: 'ba02000000',  # mov    edx,0x2
    0x490f0c2: '0f45d1',  # cmovne edx,ecx
    0x490f0d0: 'b91a40f600',  # mov    ecx,0xf6401a
    0x490f15a: '41bae8030000',  # mov    r10d,0x3e8
    0x490f194: '4c89a424e8020000',  # mov    QWORD PTR [rsp+0x2e8],r12
    0x490f1a5: 'f20f118424f0020000',  # movsd  QWORD PTR [rsp+0x2f0],xmm0
    0x490f1b3: '0f118424f8020000',  # movups XMMWORD PTR [rsp+0x2f8],xmm0
    0x490f1c3: '4c899c2408030000',  # mov    QWORD PTR [rsp+0x308],r11
    0x490f1d3: '4c899c2460030000',  # mov    QWORD PTR [rsp+0x360],r11
    0x490f1e3: '4c899c2440030000',  # mov    QWORD PTR [rsp+0x340],r11
    0x490f1f3: '4c899c2448030000',  # mov    QWORD PTR [rsp+0x348],r11
    0x490f230: '0f11842450030000',  # movups XMMWORD PTR [rsp+0x350],xmm0
    0x490f250: '0f11942430030000',  # movups XMMWORD PTR [rsp+0x330],xmm2
    0x490f258: '0f118c2420030000',  # movups XMMWORD PTR [rsp+0x320],xmm1
    0x490f260: '0f11842410030000',  # movups XMMWORD PTR [rsp+0x310],xmm0
    0x490f268: '4889b42468030000',  # mov    QWORD PTR [rsp+0x368],rsi
    0x490f270: '4889bc2470030000',  # mov    QWORD PTR [rsp+0x370],rdi
    0x490f278: '4c89842478030000',  # mov    QWORD PTR [rsp+0x378],r8
    0x490f280: '4c898c2480030000',  # mov    QWORD PTR [rsp+0x380],r9
    0x490f290: '4889b42488030000',  # mov    QWORD PTR [rsp+0x388],rsi
    0x490f298: '88942490030000',  # mov    BYTE PTR [rsp+0x390],dl
    0x490f2a7: '4889942498030000',  # mov    QWORD PTR [rsp+0x398],rdx
    0x490f2af: '4889ac24a0030000',  # mov    QWORD PTR [rsp+0x3a0],rbp
    0x490f2b7: '4c899424a8030000',  # mov    QWORD PTR [rsp+0x3a8],r10
    0x490f2bf: '4c89bc24b0030000',  # mov    QWORD PTR [rsp+0x3b0],r15
    0x490f2cf: '48899424b8030000',  # mov    QWORD PTR [rsp+0x3b8],rdx
    0x490f2df: '48899424c0030000',  # mov    QWORD PTR [rsp+0x3c0],rdx
    0x490f2ef: '48899424c8030000',  # mov    QWORD PTR [rsp+0x3c8],rdx
    0x490f2f7: '898c24d0030000',  # mov    DWORD PTR [rsp+0x3d0],ecx
    0x490f306: '48898c24d4030000',  # mov    QWORD PTR [rsp+0x3d4],rcx
    0x490f316: '888c24dc030000',  # mov    BYTE PTR [rsp+0x3dc],cl
    0x490f31d: '888424dd030000',  # mov    BYTE PTR [rsp+0x3dd],al
    0x490f33a: '488db424e8020000',  # lea    rsi,[rsp+0x2e8]
    0x490f342: 'baf8000000',  # mov    edx,0xf8
    0x47923bf: '3cc0',  # cmp    al,0xc0
    0x47923c3: 'c6431002',  # mov    BYTE PTR [rbx+0x10],0x2
    0x5483903: '41f685b039000001',  # test   BYTE PTR [r13+0x39b0],0x1
    0x548390d: '493b95a8390000',  # cmp    rdx,QWORD PTR [r13+0x39a8]
    0x5483916: '4180bd9a0b000003',  # cmp    BYTE PTR [r13+0xb9a],0x3
    0x5484003: '41f6852045000001',  # test   BYTE PTR [r13+0x4520],0x1
    0x548400d: '493b9518450000',  # cmp    rdx,QWORD PTR [r13+0x4518]
    0x5484016: '4180bd0a17000003',  # cmp    BYTE PTR [r13+0x170a],0x3
    0x2bdf30d: 'f683b039000001',  # test   BYTE PTR [rbx+0x39b0],0x1
    0x2bdf317: '483bbba8390000',  # cmp    rdi,QWORD PTR [rbx+0x39a8]
    0x2bdf325: '80bb9a0b000003',  # cmp    BYTE PTR [rbx+0xb9a],0x3
    0x5488ed4: '80bd2045000000',  # cmp    BYTE PTR [rbp+0x4520],0x0
    0x5488ee3: '488b8d18450000',  # mov    rcx,QWORD PTR [rbp+0x4518]
    0x5488ef3: '80bd0a17000003',  # cmp    BYTE PTR [rbp+0x170a],0x3
    0x548bfc9: '4180bc24b039000000',  # cmp    BYTE PTR [r12+0x39b0],0x0
    0x548bfdb: '498b8c24a8390000',  # mov    rcx,QWORD PTR [r12+0x39a8]
    0x548bfed: '4180bc249a0b000003',  # cmp    BYTE PTR [r12+0xb9a],0x3
    0x2c7444e: '4180beb039000000',  # cmp    BYTE PTR [r14+0x39b0],0x0
    0x2c7445c: '4180be9a0b000003',  # cmp    BYTE PTR [r14+0xb9a],0x3
    0x2c74469: '493b96a8390000',  # cmp    rdx,QWORD PTR [r14+0x39a8]
}

# decoder call site per case (direct rel32 call, except mtpt which calls slot 0x64dfeb0)
CASE_CALLS = {0: 0x490dc79, 1: 0x490e004, 2: 0x490dee9, 3: 0x490df4d, 4: 0x490dde0, 5: 0x490e0a5,
              6: 0x490e0e9, 8: 0x490e1e1, 9: 0x490de55, 10: 0x490e149, 11: 0x490dd9b}
MTPT_SLOT_CALL = (0x490e662, 0x64dfeb0)
OUTPUT_BASE = 0x2e8
OUTPUT_COPY = (0x490f33a, 0x490f342)
# stack stores into the output buffer: va -> (stack offset, width)
OUTPUT_STORES = {
    0x490f194: (0x2e8, 8), 0x490f1a5: (0x2f0, 8), 0x490f1b3: (0x2f8, 16), 0x490f1c3: (0x308, 8),
    0x490f260: (0x310, 16), 0x490f258: (0x320, 16), 0x490f250: (0x330, 16), 0x490f1e3: (0x340, 8),
    0x490f1f3: (0x348, 8), 0x490f230: (0x350, 16), 0x490f1d3: (0x360, 8), 0x490f268: (0x368, 8),
    0x490f270: (0x370, 8), 0x490f278: (0x378, 8), 0x490f280: (0x380, 8), 0x490f290: (0x388, 8),
    0x490f298: (0x390, 1), 0x490f2a7: (0x398, 8), 0x490f2af: (0x3a0, 8), 0x490f2b7: (0x3a8, 8),
    0x490f2bf: (0x3b0, 8), 0x490f2cf: (0x3b8, 8), 0x490f2df: (0x3c0, 8), 0x490f2ef: (0x3c8, 8),
    0x490f2f7: (0x3d0, 4), 0x490f306: (0x3d4, 8), 0x490f316: (0x3dc, 1), 0x490f31d: (0x3dd, 1),
}
# simulate-panic sites: function, stop-byte instruction, arm rule
PANIC_SITES = (
    (0x5483850, 0x5483903, 'byte & 1 != 0', 'begin A'),
    (0x5483f50, 0x5484003, 'byte & 1 != 0', 'begin B'),
    (0x2bdf270, 0x2bdf30d, 'byte & 1 != 0', 'catch-up step'),
    (0x5486720, 0x5488ed4, 'byte == 0', 'quorum-entry builder B'),
    (0x54897e0, 0x548bfc9, 'byte == 0', 'quorum-entry builder A'),
    (0x2c71eb0, 0x2c7444e, 'byte == 0', '0x2c71eb0'),
)


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 512) <= value <= (1 << 512):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_tuple(BUCKET_GUARD, "bucket guard")
    _exact_pinned(BUCKET_GUARD, "bucket guard")
    _exact_dict(CASE_CALLS, "case calls")
    _exact_pinned(CASE_CALLS, "case calls")
    _exact_dict(FIELDS, "fields")
    _exact_pinned(FIELDS, "fields")
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(I_DECODER, "i decoder", 1 << 512, -(1 << 512))
    _exact_int(JUMP_TABLE, "jump table", 1 << 512, -(1 << 512))
    _exact_tuple(MTPT_SLOT_CALL, "mtpt slot call")
    _exact_pinned(MTPT_SLOT_CALL, "mtpt slot call")
    _exact_tuple(NAMES, "names")
    _exact_pinned(NAMES, "names")
    _exact_int(OUTPUT_BASE, "output base", 1 << 512, -(1 << 512))
    _exact_tuple(OUTPUT_COPY, "output copy")
    _exact_pinned(OUTPUT_COPY, "output copy")
    _exact_dict(OUTPUT_STORES, "output stores")
    _exact_pinned(OUTPUT_STORES, "output stores")
    _exact_path(PACKET, "packet")
    _exact_tuple(PANIC_SITES, "panic sites")
    _exact_pinned(PANIC_SITES, "panic sites")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_tuple(STRUCT_NAME, "struct name")
    _exact_pinned(STRUCT_NAME, "struct name")
    _exact_path(TARGET, "target")
    _exact_int(UNKNOWN_CASE, "unknown case", 1 << 512, -(1 << 512))
    _exact_int(VISITOR, "visitor", 1 << 512, -(1 << 512))

def call_target(data, va):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    raw = read_va(data, va, 5)
    if raw[0] != 0xe8:
        raise ValueError(f'call at {va:#x} changed')
    return va + 5 + struct.unpack_from('<i', raw, 1)[0]


def slot_target(data, va):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    raw = read_va(data, va, 6)
    if raw[:2] != b'\xff\x15':
        raise ValueError(f'slot call at {va:#x} changed')
    return va + 6 + struct.unpack_from('<i', raw, 2)[0]


def arm(rule, byte):
    _exact_dict(rule, "rule")
    _exact_int(byte, "byte", 1 << 512, -(1 << 512))
    return bool(byte & 1) if rule == 'byte & 1 != 0' else byte == 0


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    if read_va(data, NAMES[0], len(NAMES[1])) != NAMES[1]:
        raise ValueError('field names changed')
    if read_va(data, STRUCT_NAME[0], len(STRUCT_NAME[1])) != STRUCT_NAME[1]:
        raise ValueError('struct name changed')
    if read_va(data, BUCKET_GUARD[0], len(BUCKET_GUARD[1])) != BUCKET_GUARD[1]:
        raise ValueError('BucketGuard name changed')

    cases = {}
    for idx in range(13):
        rel = struct.unpack('<i', read_va(data, JUMP_TABLE + 4 * idx, 4))[0]
        cases[idx] = JUMP_TABLE + rel
    for idx, f in FIELDS.items():
        if cases[idx] != f[1] or frame(fdes, f[1]) != VISITOR:
            raise ValueError(f'field {idx} case changed')
    if cases[12] != UNKNOWN_CASE:
        raise ValueError('unknown-field case changed')
    for idx, va in CASE_CALLS.items():
        if call_target(data, va) != FIELDS[idx][2]:
            raise ValueError(f'field {idx} decoder changed')
    if slot_target(data, MTPT_SLOT_CALL[0]) != MTPT_SLOT_CALL[1]:
        raise ValueError('mtpt decoder slot changed')

    covered = []
    for va, (off, width) in sorted(OUTPUT_STORES.items(), key=lambda kv: kv[1]):
        if frame(fdes, va) != VISITOR:
            raise ValueError('output store moved')
        covered.append((off - OUTPUT_BASE, width))
    spans = sorted((f[3], f[3] + f[4], f[0]) for f in FIELDS.values())
    for (a0, a1, an), (b0, b1, bn) in zip(spans, spans[1:]):
        if a1 > b0:
            raise ValueError(f'{an} overlaps {bn}')
    if spans[-1][1] > 0xf8:
        raise ValueError('field past the 0xf8-byte struct')
    for off, width in covered:
        if not any(s0 <= off and off + width <= s1 for s0, s1, _ in spans):
            raise ValueError(f'output store at struct +{off:#x} is outside every field')

    sites = []
    for fn, va, rule, label in PANIC_SITES:
        if frame(fdes, va) != fn:
            raise ValueError(f'panic site {va:#x} moved')
        sites.append({'function': hex(fn), 'stop_byte_instruction': hex(va), 'site': label, 'arms_on': rule,
                      'arms_for_byte': {str(b): arm(rule, b) for b in (0, 1, 2)}})

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'visitor': hex(VISITOR),
        'output': {'stack_buffer': f'rsp+{OUTPUT_BASE:#x}', 'size': '0xf8', 'copy': hex(OUTPUT_COPY[1]),
                   'box_base_layout_A': '+0x3908'},
        'fields': [{'index': i, 'name': f[0], 'case': hex(f[1]),
                    'decoder': hex(f[2]) if f[2] else f'slot {MTPT_SLOT_CALL[1]:#x}',
                    'struct_offset': hex(f[3]), 'size': hex(f[4]), 'box_offset_A': hex(0x3908 + f[3]),
                    'type_hint': f[5], 'default_when_absent': f[6]}
                   for i, f in sorted(FIELDS.items())],
        'field_i': {'decoder': hex(I_DECODER), 'nil': 'msgpack 0xc0 -> byte 2 (0x47923bf, 0x47923c3)',
                    'height': 'struct +0xa0 (box +0x39a8)', 'byte': 'struct +0xa8 (box +0x39b0)'},
        'panic_sites': sites,
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    _exact_tables()
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    data = binary.read_bytes()
    _, fdes, _ = fde_extents(data)
    result = bind(data, fdes)
    output.mkdir(parents=True, exist_ok=True)
    (output / 'evidence.json').write_bytes(render(result))
    return result


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print(f"fields={len(result['fields'])} panic_sites={len(result['panic_sites'])}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
