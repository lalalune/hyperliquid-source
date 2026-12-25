"""Rebuild the replica response caller and predict its nine PC-relative fields."""
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x4d6d450


def check(ok, label):
    if not ok:
        raise ValueError(label)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory(dir="work") as out:
        args = ["--offline", "--locked", "--release", "-j2", "--target-dir", out,
                "--manifest-path", str(HERE / "Cargo.toml")]
        for action, flags in [("test", []), ("rustc", ["--", "--emit=obj",
                                                       "-Cllvm-args=-inline-threshold=25"])]:
            cmd = ["cargo", "+1.95.0", action, *args, *flags]
            run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if run.returncode:
                sys.stderr.buffer.write(run.stdout)
                raise SystemExit(run.returncode)
            if action == "test":
                check(b"test tests::response_wire ... ok" in run.stdout, "wire test")
                print("response_wire Hash and empty Full PASS")
        return (Path(out) / "release/deps/replica_response.o").read_bytes()


raw = Path("artifacts/node/115/hl-node").read_bytes()
check(digest(raw) == SHA, "target")
print("node115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
elf = ELFFile(io.BytesIO(raw))
ends = {r["start"]: r["end"] for r in eh_frame_records(raw)[1]}
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def read(va, size):
    offset, = elf.address_offsets(va, size)
    return raw[offset:offset + size]


def body(start):
    return read(start, ends[start] - start)


def instructions(start):
    data = body(start)
    rows = {i.address: i for i in decoder.disasm(data, start)}
    check(sum(i.size for i in rows.values()) == len(data), hex(start))
    return rows


def direct(rows, va):
    ins = rows[va]
    check(ins.mnemonic == "call" and ins.operands[0].type == cs.CS_OP_IMM, hex(va))
    return ins.operands[0].imm


def rip(rows, va, op="lea"):
    ins = rows[va]
    arg = ins.operands[-1]
    check(ins.mnemonic == op and arg.type == cs.CS_OP_MEM and
          arg.mem.base == cs.x86.X86_REG_RIP, hex(va))
    return va + ins.size + arg.mem.disp


# Establish the placements without reading a field of the compared function.
outer = instructions(0x4d6d890)
check(read(rip(outer, 0x4d6dadf), 5) == b"resps", "outer key")
check(outer[0x4d6dafd].op_str == "rsi, [r15 + 0x58]" and
      outer[0x4d6db01].op_str == "byte ptr [rsi], 2" and
      outer[0x4d6db04].mnemonic == "jne" and outer[0x4d6db04].operands[0].imm == 0x4d6db24 and
      direct(outer, 0x4d6db0e) == 0x52f0080 and direct(outer, 0x4d6db2c) == BASE,
      "nil / response selection")
check(outer[0x4d6db31].op_str == "qword ptr [rsp + 8], r13" and
      outer[0x4d6db36].mnemonic == "jne" and outer[0x4d6db36].operands[0].imm == 0x4d6dbb0
      and read(rip(outer, 0x4d6db46), 6) == b"height", "result consumer")
print("resps +0x58 tag 2 nil, else call 0x4d6db2c ->", hex(BASE),
      "result check 0x4d6db31 before height")

keys = instructions(0x4d6d170)
peer = instructions(0x4e36af0)
check(peer[0x4e36b32].op_str == "rax, qword ptr [rsi + 8]" and
      peer[0x4e36b36].op_str == "rdx, qword ptr [rsi + 0x10]" and
      peer[0x4e36b45].op_str == "rsi, rax", "peer vector pointer and length")
slot = rip(instructions(0x4e0dfc0), 0x4e0e025, "call")
rela = elf.get_section_by_name(".rela.dyn")
bindings = [(kind, value) for addr, kind, value in struct.iter_unpack("<QQq", rela.data())
            if addr == slot]
check(bindings == [(8, 0x2eabb50)], "hex RELATIVE")
dest = {"Hash": rip(keys, 0x4d6d1c6), "Full": rip(keys, 0x4d6d299),
        "write_map_len": direct(outer, 0x4d6d8c3), "write_str": direct(outer, 0x4d6daee),
        "sequence": direct(peer, 0x4e36b48), "to_hex_raw": slot}
for key in ("Hash", "Full"):
    check(read(dest[key], 4) == key.encode(), key)
seq = instructions(dest["sequence"])
check(seq[0x531c028].operands[-1].imm == 56 and direct(seq, 0x531c055) == 0x57ceba0,
      "sequence stride and array header")
catalogue = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())
for name in ("write_map_len", "write_str", "to_hex_raw", "sequence"):
    va = bindings[0][1] if name == "to_hex_raw" else dest[name]
    data = body(va)
    print(name, hex(va), len(data), digest(data))
    if name != "sequence":
        row, = [w for w in catalogue["windows"] if w["start"] == va and name in w["label"]]
        check(row["target_body_sha256"] == digest(data) and row["relocation_qualified"],
              "helper comparison")
        if name != "to_hex_raw":
            check(row["raw_equal"], "rmp")
        print(row["id"], "raw equal", row["raw_equal_bytes"])

obj = ELFFile(io.BytesIO(build()))
code = obj.get_section_by_name(".text.response")
compiled = code.data()
target = body(BASE)
check(len(compiled) == len(target) == 354, "FDE extent")
print("object", compiled.hex())
print("target", target.hex())
rels = obj.get_section_by_name(".rela.text.response")
symbols = obj.get_section(rels["sh_link"])
fields = {}
for r in rels.iter_relocations():
    sym = symbols.get_symbol(r["r_info_sym"])
    kind, pos, add = r["r_info_type"], r["r_offset"], r["r_addend"]
    check(add == -4 and compiled[pos:pos+4] == bytes(4), "RELA placeholder")
    if kind == 2:
        start = sym["st_value"]
        key = obj.get_section(sym["st_shndx"]).data()[start:start+4].decode("ascii")
        check(key in ("Full", "Hash"), "key")
    else:
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        key, = [k for k in dest if k in name]
        check(kind == (9 if key == "to_hex_raw" else 4), name)
    predicted = struct.pack("<i", dest[key] + add - (BASE + pos))
    fields[pos] = (key, predicted)
    print(f"+{pos:#x}", {2:"PC32", 4:"PLT32", 9:"GOTPCREL"}[kind], key,
          hex(dest[key]), "A", add, "predicted", predicted.hex(), "actual", target[pos:pos+4].hex())
check(Counter(k for k, _ in fields.values()) == Counter(
    write_map_len=2, write_str=3, sequence=1, to_hex_raw=1, Hash=1, Full=1), "relocations")
excluded = {pos+i for pos in fields for i in range(4)}
check(len(excluded) == 36, "overlap")


def compare(data):
    check(len(data) == len(compiled) and all(data[i] == v for i, v in enumerate(compiled)
          if i not in excluded), "instruction")
    for pos, (key, predicted) in fields.items():
        check(data[pos:pos+4] == predicted, key)


compare(target)
rows = instructions(BASE)
pending, seen = [BASE], set()
while pending:
    pc = pending.pop()
    if pc in seen:
        continue
    seen.add(pc)
    ins = rows[pc]
    if ins.group(cs.CS_GRP_JUMP):
        check(ins.operands[0].type == cs.CS_OP_IMM, "indirect branch")
        pending.append(ins.operands[0].imm)
    if ins.mnemonic not in ("jmp", "ret"):
        pending.append(pc + ins.size)
check(seen == set(rows), "CFG coverage")
diff = [hex(i) for i, b in enumerate(compiled) if b != target[i]]
print("reachable instructions", len(seen), "raw differences", len(diff), *diff)
print("318/318 non-field bytes, 36/36 predicted field bytes")
for pos, label in [(0x16, "instruction"), (0x48, "Hash"), (0x98, "to_hex_raw"), (0x100, "sequence")]:
    corrupt = bytearray(target)
    corrupt[pos] ^= 1
    try:
        compare(corrupt)
    except ValueError as error:
        check(str(error) == label, "wrong rejection")
        print("rejected", label, hex(pos))
    else:
        raise ValueError("accepted corruption")

if "--scope" in sys.argv:
    import csv

    inventory = HERE.parent / "RE-012-node115-node-runtime-mapped-inventory/inventory.tsv"
    with inventory.open() as stream:
        snapshot = list(csv.DictReader(stream, delimiter="\t"))
    aligned = {(w["start"], w["end"]) for w in catalogue["windows"]}
    for label, subset in [("mapped", snapshot),
                          ("closure", [r for r in snapshot if r["in_closure"] == "1"])]:
        spans = [(int(r["start_va"], 16), int(r["end_va"], 16)) for r in subset]
        check(all(ends[a] == b for a, b in spans), "inventory FDE disagreement")
        print(label, len(spans), "exact aligned spans across components", len(set(spans) & aligned))
    print("overlaps", sum(a < ends[BASE] and b > BASE for a, b in aligned))
    print("runtime", catalogue["components"]["node-runtime"])
    print("extent mismatches", [hex(w["start"]) for w in catalogue["extent_mismatches"]
                                if w["component"] == "node-runtime"])
