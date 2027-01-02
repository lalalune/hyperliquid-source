"""Verify node #115's decimal parser, ten consumers and filename constants."""
import argparse
import gzip
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
from bole_rate115 import load_image
from decimal_keyed_group_sum_115 import keyed_group_sum, parse_decimal_u64

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PARSER = 0x61D0DF0
FILE = 0x603F190
INIT = 0x6042AC0
CTOR = 0x603CA60
STATS = {
    0x5EEB9C0: (0x5EEBA04, "HandleNumFilesAtLevel"),
    0x5EED240: (0x5EED27E, "HandleCompressionRatioAtLevelPrefix"),
    0x5EEE310: (0x5EEE343, "HandleLiveSstFilesSizeAtTemperature"),
    0x5EEF1C0: (0x5EEF1FF, "HandleAggregatedTablePropertiesAtLevel"),
    0x5EF4880: (0x5EF48B9, "HandleAggregatedTablePropertiesAtLevelMap"),
}
FILENAMES = {
    0x603F24F: "METADB-",
    0x603F300: "MANIFEST-",
    0x603F466: "OPTIONS-",
    0x603F4D8: "number.extension",
    0x603F757: ".old.",
}
# Address of the load of the destination, literal, then consumer sites.
STRINGS = [
    (0x6042AFB, b"CURRENT", []),
    (0x6042B26, b"OPTIONS-", [0x603F369]),
    (0x6042B4A, b"dbtmp", [0x603F3AC, 0x603F562]),
    (0x6042B6E, b"sst", [0x603F52D]),
    (0x6042B92, b"ldb", [0x603F541]),
    (0x6042BB6, b"blob", [0x603F555]),
    (0x6042BDA, b"archive", [0x603F4B7]),
]


def digest(data):
    return sha256(data).hexdigest()


def decode(im):
    base, text = im.text_bytes()
    if not (digest(im.blob) == NODE):
        raise AssertionError()
    vendor = HERE.parent / "RE-002-node115-vendor-census"
    census = json.loads((vendor / "census.json").read_bytes())
    if not (census["target"]["sha256"] == NODE):
        raise AssertionError()
    parsed, = (r for r in census["records"] if r["start"] == PARSER)
    if not (parsed["symbol"] == "_ZN7rocksdb20ConsumeDecimalNumberEPNS_5SliceEPm"):
        raise AssertionError()
    if not (parsed["candidate_versions"] == ["0.11.0+8.1.1"]):
        raise AssertionError()
    if not (not parsed["relocations"] and parsed["raw_equal"]):
        raise AssertionError()
    link = HERE.parent / "RE-002-node115-rocksdb-snappy-source-link"
    report = json.loads((link / "linked-comparison.json").read_bytes())
    if not (report["target_sha256"] == NODE):
        raise AssertionError()
    records = {r["start"]: r for r in report["records"]}
    built = (link / "linked-code.bin").read_bytes()
    symbols = {a: label for a, (_, label) in STATS.items()}
    symbols.update({FILE: "13ParseFileName", INIT: "_GLOBAL__sub_I_filename.cc",
                    CTOR: "basic_string", PARSER: "ConsumeDecimalNumber"})
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = {}
    for a, name in symbols.items():
        end = im.exact_fde(a)[1]
        raw = text[a-base:end-base]
        if a == PARSER:
            off = parsed["source_offset"]
            if not (end == parsed["end"]):
                raise AssertionError()
            if not (digest(raw) == parsed["source_body_sha256"]):
                raise AssertionError()
            if not (raw == (vendor / "bodies.bin").read_bytes()[off:off+len(raw)]):
                raise AssertionError()
        else:
            row = records[a]
            if not (end == row["end"] and any(name in b["symbol"] for b in row["builds"])):
                raise AssertionError()
            if not (raw == built[row["offset"]:row["offset"]+len(raw)]):
                raise AssertionError()
            if not (digest(raw) == row["sha256"]):
                raise AssertionError()
        ins = list(md.disasm(raw, a))
        if not (sum(i.size for i in ins) == len(raw)):
            raise AssertionError()
        code.update((i.address, i) for i in ins)
        print(hex(a), hex(end), len(raw), digest(raw), name)

    # Require a full scan of .text and instruction boundaries in these callers.
    hits = {base+m.start() for m in re.finditer(b"\xe8", text)
            if m.start()+5 <= len(text) and
            base+m.start()+5+struct.unpack_from("<i", text, m.start()+1)[0] == PARSER}
    if not (hits == {a for a, _ in STATS.values()} | FILENAMES.keys()):
        raise AssertionError()
    for a in sorted(hits):
        i = code[a]
        parent = im.fde(a)[0]
        if not (i.mnemonic == "call" and i.operands[0].imm == PARSER):
            raise AssertionError()
        if not (parent == FILE if a in FILENAMES else STATS[parent][0] == a):
            raise AssertionError()
        # Capture the instructions after each call through the result test.
        seq = []
        p = a + i.size
        while p < a + 36:
            ins = code[p]
            seq.append(ins.mnemonic + " " + ins.op_str)
            p += ins.size
        if not ("test al, al" in seq and seq[seq.index("test al, al")+1].startswith("je ")):
            raise AssertionError()
        if parent in STATS:
            if not (any("[rsp + 8]" in s for s in seq) and any(s.startswith("jne ") for s in seq)):
                raise AssertionError()
        elif a in (0x603F24F, 0x603F300):
            if not ("cmp qword ptr [rsp + 0x28], 0" in seq and "jne 0x603f668" in seq):
                raise AssertionError()
        elif a == 0x603F4D8:
            if not ("cmp rax, 1" in seq and "cmp byte ptr [rdx], 0x2e" in seq):
                raise AssertionError()
        else:
            if not ("mov qword ptr [r12], rax" in seq and not any("[rsp + 0x28]" in s for s in seq)):
                raise AssertionError()
        print(hex(a), FILENAMES.get(a, symbols[parent]), " | ".join(seq))
    for a, expected in [(0x61D0E56, "0fbe02"), (0x61D0E3C, "4883c201"),
                        (0x61D0E47, "488917"), (0x61D0E4D, "48894708"),
                        (0x5EEE3A3, "0fb68ab7000000"), (0x5EEE3AA, "4839f9"),
                        (0x5EEE3AF, "4c034210")]:
        if not (code[a].bytes.hex() == expected):
            raise AssertionError()
    return code


def check_names(im, code):
    def rip(a):
        i = code[a]
        mem, = (o.mem for o in i.operands if o.type == cs.x86.X86_OP_MEM)
        if not (mem.base == cs.x86.X86_REG_RIP):
            raise AssertionError()
        return a + i.size + mem.disp

    bss = im.named[".bss"]
    init = im.named[".init_array"]
    slot, = (a for a, dst in im.relative().items() if dst == INIT)
    if not (slot == 0x63F3930 and (slot-init["address"]) % 8 == 0):
        raise AssertionError()
    if not (init["address"] <= slot <= init["address"]+init["size"]-8):
        raise AssertionError()
    print("initializer", hex(slot), "->", hex(INIT))
    for idx, (a, value, uses) in enumerate(STRINGS):
        dest, literal = rip(a), rip(a+7)
        if not (dest == 0x6505AC0 - idx * 32):
            raise AssertionError()
        if not (bss["address"] <= dest <= bss["address"]+bss["size"]-32):
            raise AssertionError()
        off = im.offset(literal)
        if not (im.blob[off:off+len(value)+1] == value+b"\0"):
            raise AssertionError()
        if not (code[a+7].op_str.startswith("rsi, ")):
            raise AssertionError()
        reg = "rbp" if idx == 0 else "r12"
        if not (code[a].op_str.startswith(reg+", ")):
            raise AssertionError()
        if not (code[a+14].op_str == "rdi, "+reg):
            raise AssertionError()
        if not (code[a+17].mnemonic == "call" and code[a+17].operands[0].imm == CTOR):
            raise AssertionError()
        if not (all(rip(site) == dest for site in uses)):
            raise AssertionError()
        print(hex(a), value.decode(), hex(literal), "->", hex(dest), *(hex(s) for s in uses))

    # Prefix checks encoded as overlapping immediates or adjacent comparisons.
    def imm(a, size):
        return code[a].operands[-1].imm.to_bytes(size, "little")

    if not (imm(0x603F219, 4) == b"META" and imm(0x603F226, 4) == b"ADB-"):
        raise AssertionError()
    if not (imm(0x603F2C6, 8) + imm(0x603F2DA, 1) == b"MANIFEST-"):
        raise AssertionError()
    if not (imm(0x603F724, 4) + imm(0x603F731, 1) == b".old."):
        raise AssertionError()
    if not (code[0x603F7C0].op_str == "qword ptr [rsp + 0x28], rbp"):
        raise AssertionError()
    if not (code[0x603F7C5].op_str == "r14d, 1"):
        raise AssertionError()
    if not (code[0x603F7CB].operands[0].imm == 0x603F45C):
        raise AssertionError()
    if not (digest((HERE / "filenames.log").read_bytes()) == (
        "b9616d16c02d2b2e3cb24531125d5f767860149ba929553f322be436c060bdc0")):
        raise AssertionError()


def check_views(prior):
    rows = gzip.decompress((HERE / "twobytes.bin.gz").read_bytes())
    if not (digest(rows) == "612b89e5f6b45f7c6f7d96267126790039692d322fefedcc23d1f727cf4bb9b2"):
        raise AssertionError()
    if not (len(rows) == 3 * 65536):
        raise AssertionError()
    if prior:
        if not (digest(prior.read_bytes()) == (
            "619ae3ebd244c2bc537190f1a1cd40185793dae816fcf08d5b8fc1c0e8addc42")):
            raise AssertionError()
        old = runpy.run_path(str(prior))
    groups = [[(12, 5), (12, (1 << 64)-4), (7, 10)]]
    wrong = sums = 0
    for n in range(65536):
        pair = n.to_bytes(2, "little")
        view = memoryview(pair).cast("H")
        ok, value, left = rows[n*3:n*3+3]
        expected = bool(ok), value, pair[2-left:]
        if not (parse_decimal_u64(view) == expected):
            raise AssertionError()
        total = {12: 1, 7: 10}.get(value, 0)
        result = (True, total) if ok and not left else (False, None)
        if not (keyed_group_sum(view, 1, groups) == result):
            raise AssertionError()
        if prior:
            x, y, z = old["parse_decimal_u64"](view)
            wrong += (x, y, bytes(z)) != expected
            sums += old["keyed_group_sum"](view, 1, groups) != result
    if prior:
        print("prior mismatches", wrong, "parser,", sums, "getter")
        if not ((wrong, sums) == (2560, 110)):
            raise AssertionError()
    print("65536 byte pairs match the public parser and the caller rule")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--prior", type=Path)
    opts = ap.parse_args()
    image = load_image()
    check_names(image, decode(image))
    check_views(opts.prior)
