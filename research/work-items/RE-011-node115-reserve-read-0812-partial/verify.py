"""PARTIAL: localize node 115 read callback 0x0812 (0x38e64b0, 2,191 B). Not a byte match."""
import argparse
from collections import Counter
import difflib
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x38e64b0, 0x38e6d3f
CRATE = "evm_reserve_read_0812"
NEEDLE = "21evm_reserve_read_08127reserve"
FLAGS = ["-Ccodegen-units=2"]
BUILDS = PACKET / "builds.json"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, data):
        require(digest(data) == TARGET_SHA, 'Target digest differs')
        self.data = data
        self.sections = sections(data)

    def read(self, va, size):
        for s in self.sections:
            if s['address'] and s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'Unmapped {va:#x}')


def helper_name(image):
    code = image.read(HELPER_LEA, 19)
    require(code[:3] == b'\x48\x8d\x05' and code[7:15] == b'\x49\x89\x46\x10\x49\xc7\x46\x18',
            'Type-check helper code differs')
    at = HELPER_LEA + 7 + struct.unpack('<i', code[3:7])[0]
    name = image.read(at, struct.unpack('<I', code[15:19])[0])
    require(name == HELPER_NAME, f'Helper type name is {name!r}')
    return name.decode()


def call_sites(image):
    lo, hi = CALL_RANGE
    code = image.read(lo, hi - lo)
    hits = []
    for at in range(len(code) - 4):
        if code[at] == 0xe8 and lo + at + 5 + struct.unpack_from('<i', code, at + 1)[0] == START:
            hits.append(lo + at)
    return tuple(hits)


def object_function(path, needle):
    data = path.read_bytes()
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, shstrndx = struct.unpack_from('<HHH', data, 58)
    heads = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]

    def body(i):
        return data[heads[i][4]:heads[i][4] + heads[i][5]]
    symtab = next((i for i, h in enumerate(heads) if h[1] == 2), None)
    if symtab is None:
        return None
    strings = body(heads[symtab][6])

    def name(at, table=strings):
        return table[at:table.index(b'\0', at)].decode()

    def raw(symbol):
        return name(symbol[0]) if symbol[1] & 15 != 3 else name(heads[symbol[3]][0], body(shstrndx))
    symbols = [struct.unpack_from('<IBBHQQ', body(symtab), at) for at in range(0, heads[symtab][5], 24)]
    hits = [s for s in symbols if s[1] & 15 == 2 and s[5] and needle in name(s[0])]
    if not hits:
        return None
    require(len(hits) == 1, f'Ambiguous symbol {needle}')
    _, _, _, index, value, size = hits[0]
    relocations = []
    for i, head in enumerate(heads):
        if head[1] != 4 or head[7] != index:
            continue
        rows = body(i)
        for at in range(0, len(rows), 24):
            offset, info, addend = struct.unpack_from('<QQq', rows, at)
            if value <= offset < value + size:
                symbol = re.sub(r'17h[0-9a-f]{16}E', 'E', raw(symbols[info >> 32]))
                symbol = re.sub(r'\.llvm\.\d+$', '', re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.', symbol))
                relocations.append({'offset': offset - value, 'width': 4, 'kind': info & 0xffffffff,
                                    'addend': addend, 'symbol': symbol})
    relocations.sort(key=lambda r: r['offset'])
    return {'hex': body(index)[value:value + size].hex(), 'relocations': relocations}



def rebuild():
    with tempfile.TemporaryDirectory(prefix="evm-0812-") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp)
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--quiet",
                        "--manifest-path", str(PACKET / "harness/Cargo.toml"), "--bin", CRATE,
                        "--", "-Csave-temps", *FLAGS], check=True, env=env)
        found = None
        for path in sorted((Path(tmp) / "release/deps").glob(CRATE + "-*.o")):
            item = object_function(path, NEEDLE)
            if item:
                require(found is None or found == item, "Two bodies for the callback")
                found = item
        require(found is not None, "Callback body missing")
        return {"k2": found}


def listing(code, base):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL
    return [(i.address, i.size, i.mnemonic, i.op_str) for i in md.disasm(code, base)]


REG = re.compile(r"\b(r\d+[dwb]?|[re]?[abcd]x|[abcd]l|[re]?[sd]il?|[re]?[sb]pl?|xmm\d+)\b")


def shape(rows):
    """Instruction text with registers, stack offsets and absolute targets erased."""
    out = []
    for _, _, mnemonic, ops in rows:
        ops = REG.sub("R", ops)
        ops = re.sub(r"R \+ 0x[0-9a-f]+", "R + o", ops)
        if mnemonic.startswith("j") or mnemonic == "call":
            ops = "X" if re.fullmatch(r"0x[0-9a-f]+", ops) else ops
        ops = re.sub(r"rip \+ 0x[0-9a-f]+", "rip + X", ops).replace("[rip]", "[rip + X]")
        out.append(mnemonic + " " + ops)
    return out


def target_calls(code):
    out = []
    for at, size, mnemonic, _ in listing(code, START):
        if mnemonic != "call":
            continue
        rel = at - START
        if code[rel] == 0xE8:
            out.append(hex(at + size + struct.unpack_from("<i", code, rel + 1)[0]))
        elif code[rel:rel + 2] == bytes([0xFF, 0x15]):
            out.append("slot:" + hex(at + size + struct.unpack_from("<i", code, rel + 2)[0]))
    return out


def built_calls(item):
    body = bytes.fromhex(item["hex"])
    out = []
    for at, size, mnemonic, _ in listing(body, 0):
        if mnemonic != "call":
            continue
        hit = [r["symbol"] for r in item["relocations"] if at < r["offset"] < at + size]
        if hit:
            out.append(hit[0])
    return out


CALLEES = [
    ("12decode_token", "0x3897200"),
    ("alloy_sol_types..errors..Error", "0x38f9750"),
    ("_rjem_malloc", "slot:0x64df480"),
    ("8describe", "0x46de430"),
    ("binary_search_by", "0x4556410"),
    ("errors..NodeError$GT$E", "0x3d57b80"),
    ("__udivti3", "slot:0x64dfaf8"),
    ("22yearly_borrow_rate_bps", "0x36a0b30"),
    ("15utilization_bps", "0x36a08b0"),
    ("15utilization_f64", "slot:0x64e8d50"),
    ("errors..NodeError$GT$$GT$4from", "slot:0x64e9570"),
    ("_rjem_sdallocx", "slot:0x64df4a0"),
    ("alloc..vec..Vec$LT$u8$GT$$GT$$GT$4from", "slot:0x64df948"),
    ("12handle_error", "slot:0x64df498"),
    ("_Unwind_Resume", "0x63f0a50"),
    ("16panic_in_cleanup", "slot:0x64df4c0"),
    ("20___rust_panic_cleanup", "slot:0x64dfe88"),
    ("16argument_summary", "slot:0x64e0b20"),
    ("13panic_message", "0x452a890"),
    ("Box$LT$dyn$u20$core..any..Any", "0x38fec20"),
]


def callee(symbol):
    hits = [want for key, want in CALLEES if key in symbol]
    require(len(hits) == 1, "No single callee for " + symbol)
    return hits[0]


def facts(image, builds):
    target = image.read(START, END - START)
    item = builds["k2"]
    body = bytes.fromhex(item["hex"])
    out = {"target": {"start": hex(START), "size": len(target)}, "built_size": len(body)}
    out["byte_match"] = bool(len(body) == len(target)
                             and compare(body, target, item["relocations"])["relocation_qualified"])
    tc, bc = target_calls(target), [callee(s) for s in built_calls(item)]
    out["calls"] = {"target": len(tc), "built": len(bc)}
    extra = sorted((Counter(bc) - Counter(tc)).elements())
    missing = sorted((Counter(tc) - Counter(bc)).elements())
    out["calls_only_in_build"], out["calls_only_in_target"] = extra, missing
    out["same_call_order"] = tc == bc
    require(not extra and not missing, "Call multisets differ")
    a, b = shape(listing(target, START)), shape(listing(body, 0))
    out["instructions"] = {"target": len(a), "built": len(b)}
    out["shape_diff_lines"] = sum(1 for x in difflib.unified_diff(a, b, lineterm="", n=0)
                                  if x[:1] in "+-" and not x.startswith(("---", "+++")))
    require(not out["byte_match"], "Body matches: promote this packet")
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="rebuild the harness and compare with builds.json")
    parser.add_argument("--write", action="store_true", help="with --rebuild, rewrite builds.json")
    args = parser.parse_args()
    image = Image(TARGET.read_bytes())
    builds = json.loads(BUILDS.read_text()) if BUILDS.exists() else None
    if args.rebuild:
        fresh = rebuild()
        if args.write:
            BUILDS.write_text(json.dumps(fresh, indent=1, sort_keys=True) + "\n")
            builds = fresh
        require(fresh == builds, "Rebuilt body differs from builds.json")
        print("rebuild: identical to builds.json")
    print(json.dumps(facts(image, builds), indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
