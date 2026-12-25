# SPDX-License-Identifier: MIT
"""Offline child build and held-out token_to_genesis value edge."""
import csv
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run without -O")
target = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(target).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
index = {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        if row["section"] == ".text":
            index[int(row["start_va"], 16)] = row
with open("artifacts/node/115/hl-node", "rb") as f:
    elf = ELFFile(f)
    ranges = {s: elf.get_section_by_name(s).header for s in
              (".text", ".eh_frame", ".rodata")}


def read(a, n, section=".text"):
    h = ranges[section]
    off = a - h.sh_addr
    assert 0 <= off <= h.sh_size - n
    return target[h.sh_offset + off:h.sh_offset + off + n]


def body(a):
    row = index[a]
    f = int(row["fde_va"], 16)
    size, back, delta, n = struct.unpack("<IIiI", read(f, 16, ".eh_frame"))
    assert size >= 12 and f + 4 - back == int(row["cie_va"], 16)
    assert f + 8 + delta == a and a + n == int(row["end_va"], 16)
    return read(a, n)


build = Path("work/065build").resolve()
version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
assert version.startswith("rustc 1.95.0 ")
print(version, "capstone", cs.__version__)
subprocess.run(["cargo", "+1.95.0", "build", "-j2", "-q", "--release", "--locked",
                "--offline", "--bin", "recon", "--manifest-path",
                "src/node115-assets-token-genesis-ser/b/Cargo.toml"], check=True,
               env=dict(os.environ, CARGO_TARGET_DIR=str(build),
                        RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -A warnings"))
edges = []
sections = {}
helper_bodies = {}
for path in sorted((build / "release/deps").glob("recon-*.rcgu.o")):
    with path.open("rb") as f:
        obj = ELFFile(f)
        for s in obj.iter_sections():
            if not s.name.startswith(".rela.text."):
                continue
            name = s.name[len(".rela.text."):]
            if "token_genesis_ser" not in name and not name.endswith("5recon4main"):
                continue
            code = obj.get_section(s["sh_info"]).data()
            if "11collect_seq" in name and "8BTreeSet" in name:
                helper_bodies[name] = code
            rels = []
            for r in s.iter_relocations():
                sym = obj.get_section(s["sh_link"]).get_symbol(r["r_info_sym"])
                entry = (r["r_offset"], r["r_info_type"], r["r_addend"], sym.name)
                if "12TokenGenesis" in name and len(code) == 1083 and entry[1] == 2:
                    data = obj.get_section(sym["st_shndx"]).data()
                    start = sym["st_value"]
                    assert data[start:start + 23] == b"existing_token_balances"
                rels.append(entry)
                if sym.name.endswith(("12exercise_all", "6tokgen8exercise")) or (
                        name.endswith("6tokgen8exercise") and "12TokenGenesis" in sym.name
                        and "9serializeQ" in sym.name and "rmp_serde" in sym.name):
                    edges.append((name, entry, code))
            if "12TokenGenesis" in name and "9serializeQ" in name and len(code) == 1083:
                assert name not in sections
                sections[name] = code, rels
(symbol, (built, rels)), = sections.items()
caller, = [a for a, _, _ in edges if a.endswith("5recon4main")]
for label, suffix, kind in [("main", "12exercise_all", 9), ("exercise_all", "6tokgen8exercise", 9),
                            ("exercise", symbol, 4)]:
    (entry, code), = [(r, b) for a, r, b in edges if a == caller and r[3].endswith(suffix)]
    off, typ, add, caller = entry
    assert typ == kind and add == -4
    print(label, "RELA", off, typ, add, code[off-(2 if kind == 9 else 1):off+4].hex())
assert caller == symbol
print("owned TokenGenesis", built.hex())
mask = set()
roles = ["4User", "anon.", "5Token", "8BTreeSet", *(["do_reserve_and_handle"] * 7)]
for (off, typ, add, name), role in zip(rels, roles, strict=True):
    assert role in name and add == -4 and typ == (2 if role == "anon." else 4)
    mask.update(range(off, off + 4))
    print("RELA", off, typ, add, role)
assert len(mask) == 44
print("child helper sizes", sorted(len(s) for s in helper_bodies.values()))


def differences(x, y):
    return [i for i, (a, b) in enumerate(zip(x, y, strict=True)) if a != b]


# Select without reading any operand in the outer sequence.
scores = {}
for a, row in index.items():
    if int(row["size"]) == len(built):
        diff = differences(built, body(a))
        scores[a] = sorted(set(diff) - mask)
def call_dest(code, base, off):
    assert code[off - 1] == 0xe8
    return base + off + 4 + struct.unpack_from("<i", code, off)[0]


seq = 0x412eff0
reserve = call_dest(body(seq), seq, 0x412f6f2 - seq)
assert len(body(reserve)) == 142
assert {a for a, d in scores.items() if not d} == {0x3bfdb40, 0x4d77e00}
pool = []
for a, d in scores.items():
    if d:
        continue
    k = a + rels[1][0] + 4
    shared = {call_dest(body(a), a, off) for off, *_ in rels[4:]}
    assert len(shared) == 1
    assert read(k + struct.unpack("<i", read(k - 4, 4))[0], 23, ".rodata") == b"existing_token_balances"
    print(hex(a), "existing_token_balances reserve x7", hex(next(iter(shared))))
    if shared == {reserve}:
        pool.append(a)
winner, = pool
set_helper = call_dest(body(winner), winner, rels[3][0])
print("target set helper", hex(set_helper), len(body(set_helper)))
assert scores[0x2759150] == [71, 72, 372, 373]
print("1083-byte FDEs", len(scores), "unique", hex(winner), "raw equal",
      1083 - len(differences(built, body(winner))), "twin literal differences", scores[0x2759150])
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def cfg(a, code):
    ins = {i.address: i for i in md.disasm(code, a)}
    assert sum(i.size for i in ins.values()) == len(code)
    seen = {}
    todo = [a]
    while todo:
        p = todo.pop()
        if p in seen or p not in ins:
            continue
        i = ins[p]
        seen[p] = i
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "ud2"):
            todo.append(p + i.size)
    return seen


outer = 0x3c13960
parent = cfg(outer, body(outer))
collector = cfg(seq, body(seq))


def check(ins, p, expected):
    i = ins[p]
    assert i.mnemonic + " " + i.op_str == expected, hex(p)


def binding(ins, keybytes):
    assert keybytes == b"token_to_genesis"
    for p, want in [
        (0x3c139da, "mov r15, qword ptr [r15]"),
        (0x3c140c5, "cmp byte ptr [rax + 0xb], 0"), (0x3c140c9, "je 0x3c140eb"),
        (0x3c140d2, "mov edx, 0x10"), (0x3c140dc, "call 0x41c6110"),
        (0x3c140e5, "jne 0x3c15497"), (0x3c140eb, "lea rsi, [r15 + 0x570]"),
        (0x3c140f5, "jne 0x3c14124"), (0x3c14122, "jmp 0x3c14148"),
        (0x3c14129, "call 0x4561e80"), (0x3c14142, "mov r8d, 2"),
        (0x3c14148, "mov qword ptr [rsp + 8], r8"),
        (0x3c1417e, "lea rdx, [rsp + 8]"), (0x3c14188, "call 0x412eff0")]:
        check(ins, p, want)


lea = parent[0x3c140cb]
assert lea.mnemonic == "lea" and lea.op_str.startswith("rsi, [rip")
keybytes = read(lea.address + lea.size + lea.disp, 16, ".rodata")
binding(parent, keybytes)
print(keybytes.decode(), "base+0x570 call 0x3c14188 ->", hex(seq))
ring = cfg(0x4561e80, body(0x4561e80))
for p, reg in [(0x4561ec1, "rcx"), (0x4561ecc, "rdx"), (0x4561ed7, "rdi")]:
    check(ring, p, f"lea {reg}, [{reg} + {reg}*2]")
    check(ring, p + 4, f"shl {reg}, 5")


def rows(ins):
    for p, want in [
        (0x412f001, "mov rax, rdx"), (0x412f05f, "movups xmm0, xmmword ptr [rax]"),
        (0x412f086, "movups xmmword ptr [rsp + 0x110], xmm0"),
        (0x412f147, "cmp dword ptr [rsp + 0x110], 2"), (0x412f14f, "je 0x412f18e"),
        (0x412f151, "jmp 0x412f200"), (0x412f18e, "mov rbx, qword ptr [rsp + 0x118]"),
        (0x412f1cf, "lea rax, [rbx + 0x60]"), (0x412f1d3, "mov qword ptr [rsp + 0x118], rax"),
        (0x412f1db, "lea r12, [rbx + 8]"), (0x412f1e2, "jne 0x412f217"),
        (0x412f203, "call 0x37c9e40"), (0x412f208, "mov rbx, rax"),
        (0x412f20b, "mov r12, rdx"), (0x412f211, "je 0x412f703"),
        (0x412f222, "jne 0x412f240"), (0x412f248, "jne 0x412f3a0"),
        (0x412f3b9, "mov byte ptr [rcx + rax], 0x92"),
        (0x412f411, "mov rdx, rbx"), (0x412f414, "call 0x41cfc10"),
        (0x412f422, "jne 0x412f530"), (0x412f43b, "je 0x412f4f2"),
        (0x412f4f5, "mov rsi, r12"), (0x412f4f8, "mov rdx, r13")]:
        check(ins, p, want)
    assert all("r12" not in [i.reg_name(r) for r in i.regs_access()[1]]
               for p, i in ins.items() if 0x412f217 <= p < 0x412f4fb)


rows(collector)
print("ring stride 3<<5=96 value +8; tree rax/rdx; pair 0x92 key 0x41cfc10")
check(collector, 0x412f6f1, f"call {reserve:#x}")
check(collector, 0x412f6fe, "jmp 0x412f3b1")
registry = json.loads(Path("research/byte-windows/dep-rmp-l1map-sequences.json").read_text())
window, = [w for w in registry["windows"] if w["start"] == seq]
src = window["source"]
prior = Path(src["path"]).read_bytes()[src["offset"]:][:src["length"]]
assert hashlib.sha256(prior).hexdigest() == src["body_sha256"]
record = json.loads(Path(window["evidence"]).read_text())["records"][window["relocations"]["pointer"][1]]
fields = [r["offset"] for r in record["relocations"]]
assert fields == [532, 708, 899, 1061, 1292]
actual = body(seq)
diff = differences(prior, actual)
assert len(diff) == 18 and all(any(o <= d < o + 4 for o in fields) for d in diff)
off = fields[-1]
assert prior[off:off + 4] == bytes(4)
prediction = struct.pack("<i", winner - (seq + off + 4))


def verify_edge(code):
    assert code[off:off + 4] == prediction
    check(cfg(seq, code), seq + off - 1, f"call {winner:#x}")


verify_edge(actual)
assert call_dest(actual, seq, off) != 0x4d77e00
print("rejected alternate 0x4d77e00 by reserve and held-out destination")
print("registered", window["id"], "raw", len(actual) - len(diff), "/", len(actual), "diff", diff)
print("held out PLT32 +1292 A=-4", prior[off:off+4].hex(), "predicted", prediction.hex(),
      "observed", actual[off:off+4].hex(), "remaining differences", [d for d in diff if d < off])


def reject(label, test, *args):
    try:
        test(*args)
    except AssertionError:
        print("rejected", label)
        return
    raise AssertionError(label)


def corrupt(offset):
    copy = bytearray(actual)
    copy[offset] ^= 1
    return bytes(copy)


reject("field key", binding, parent, b"token_to_genesix")
reject("row value offset", rows, cfg(seq, corrupt(0x412f1de - seq)))
reject("held-out displacement", verify_edge, corrupt(off))
print("PASS")
