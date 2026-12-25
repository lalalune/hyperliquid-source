"""Offline TemplateRole caller and payload proof. Run from repository root."""
import csv
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_GRP_RET
from capstone.x86 import X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires assertions")
packet = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node")
raw = node.read_bytes()
assert hashlib.sha256(raw).hexdigest() == digest
print("node115", digest)
elf = ELFFile(node.open("rb"))
sections = [elf.get_section_by_name(n) for n in (".text", ".rodata", ".data.rel.ro", ".eh_frame")]


def data(a, n):
    sec, = [s for s in sections if s["sh_addr"] <= a and a+n <= s["sh_addr"]+s["sh_size"]]
    offset = a - sec["sh_addr"] + sec["sh_offset"]
    return raw[offset:offset+n]


md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
caller = 0x25d8cb0
key, ident = 0x1debf40, 0x1e21040
side, unit, parent = 0x1e0c420, 0x1e3e7c0, 0x1e07570
pair, string = 0x1e41440, 0x1e41b20
starts = {caller, key, ident, side, unit, parent, pair, string}
functions = {}
ins = {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        a = int(row["start_va"], 16)
        if a not in starts:
            continue
        va = int(row["fde_va"], 16)
        cie, rel, size = struct.unpack("<IiI", data(va+4, 12))
        assert va+4-cie == int(row["cie_va"], 16)
        assert va+8+rel == a and a+size == int(row["end_va"], 16)
        body = list(md.disasm(data(a, size), a))
        assert sum(i.size for i in body) == size
        functions[a] = {i.address: i for i in body}
        ins.update(functions[a])
        print(f"fde {va:x} {a:x}+{size} instructions={len(body)}")
assert starts == functions.keys()


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def rip(i):
    op, = [o for o in i.operands if o.mem.base == X86_REG_RIP and o.type == 3]
    return i.address+i.size+op.mem.disp


record = next(x for x in json.loads((packet.parent / "RE-001-node115-exact-copy-registration/differing.json").read_text())["records"] if x["start"] == caller)
src = record["source"]
with open(src["path"], "rb") as f:
    f.seek(src["offset"])
    prior = f.read(src["length"])
assert hashlib.sha256(prior).hexdigest() == src["body_sha256"]
diff = {j for j, (x, y) in enumerate(zip(prior, data(caller, 843))) if x != y}
fields = {r["offset"] for r in record["relocations"]}
assert len(prior) == 843 and len(diff) == 57 and len(fields) == 28
assert diff <= {j+k for j in fields for k in range(4)}
print("prior caller raw differences", len(diff), "affected rel32 offsets", *[hex(j) for j in sorted(fields) if diff.intersection(range(j,j+4))])

# Bound both indirect switches to the actual load, sign-extension and base addition.
edges = {}
for site, callee, table, targets in [
    (0x25d8d49, ident, 0x25d8d53, [0x25d8f41, 0x25d8d63, 0x25d8f41, 0x25d8df6]),
    (0x25d8db2, key, 0x25d8dc0, [0x25d8dd0, 0x25d8e41, 0x25d8e07, 0x25d8e2a]),
]:
    assert ins[site].mnemonic == "call" and ins[site].operands[0].imm == callee
    base = rip(ins[table])
    actual = [base+n for n in struct.unpack("<4i", data(base, 16))]
    assert actual == targets
    for addr in range(site, table+16):
        if addr in ins:
            show(ins[addr])
    assert [ins[table+j].op_str for j in (7, 11, 14)] == ["rax, dword ptr [rcx + rax*4]", "rax, rcx", "rax"]
    edges[table+14] = actual
    print(f"switch {base:x}", *map(hex, actual))


def reachable(start, entry):
    seen, todo = set(), [entry]
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = functions[start][pc]
        if i.group(CS_GRP_JUMP):
            if i.operands[0].type == X86_OP_IMM:
                todo.append(i.operands[0].imm)
            else:
                todo.extend(edges[pc])
        if not i.group(CS_GRP_RET) and i.mnemonic not in ("jmp", "ud2"):
            todo.append(pc+i.size)
    return seen


def calls(start, entry, dest):
    return sorted(pc for pc in reachable(start, entry) if ins[pc].mnemonic == "call"
                  and ins[pc].operands[0].type == X86_OP_IMM and ins[pc].operands[0].imm == dest)


assert set(edges) <= reachable(caller, caller)
for entry, dest in zip(edges[0x25d8dce], (side, unit, parent)):
    site, = calls(caller, entry, dest)
    show(ins[site])
    assert not any(calls(caller, entry, other) for other in (side, unit, parent) if other != dest)
for addr in (0x25d8d63, 0x25d8f56, 0x25d8f06):
    show(ins[addr])
for dest, helper in ((side, pair), (parent, string), (pair, string)):
    sites = calls(dest, dest, helper)
    assert len(sites) == 2
    for pc in sites:
        show(ins[pc])
assert calls(pair, 0x1e41536, string) == [0x1e4158a]
null = [ins[a] for a in (0x1e3e82d, 0x1e3e857, 0x1e3e86f, 0x1e3e887)]
assert bytes(i.operands[1].imm for i in null) == b"null"
for i in null:
    show(i)

relas = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
         if r["r_info_type"] == 8 and 0x6422900 <= r["r_offset"] < 0x6432da0}


def literal(addr):
    length, = struct.unpack("<Q", data(addr+8, 8))
    return data(relas[addr], length)


assert literal(rip(ins[0x25d8f45])) == b"struct variant"
assert 0x25d8f56 in reachable(caller, 0x25d8f41)
assert 0x25d8f56 not in reachable(caller, 0x25d8d63)
show(ins[0x25d8f45])
print("bare tags 0,2 expected: struct variant")
assert calls(side, 0x1e0c61e, pair) == [0x1e0c692]
assert calls(parent, 0x1e0779a, string) == [0x1e07815]
names = [literal(0x6432d68+16*j) for j in range(3)]
assert names == [b"StandaloneOutcome", b"Question", b"QuestionOutcome"]
with (packet.parent / "risk-outcome-kind-codec-115/reader-cases.tsv").open() as f:
    cases = {r["input_hex"]: r for r in csv.DictReader(f, delimiter="\t")}
for tag, name in enumerate(names):
    for suffix, reader in [(b"", ident), (b":", key)]:
        value = b'"'+name+b'"'+suffix
        assert cases[value.hex()][hex(reader)] == f"ok:{tag}@{len(value)}"
    print("reader tag", tag, name.decode())
for reader in (key, ident):
    assert any(i.mnemonic == "lea" and "rip" in i.op_str and rip(i) == 0x6432d68
               for i in functions[reader].values())

expected = set()
for tag, lea, desc, cmp, first, last in [
    (0, 0x25d8dd0, 0x1e0cae3, 0x1e0c579, 0x1e0c584, 0x1e0c595),
    (2, 0x25d8e07, 0x1e07b75, 0x1e076f0, 0x1e076fa, 0x1e07705),
]:
    field = literal(rip(ins[lea]))
    label = literal(rip(ins[desc]))
    assert label == b"struct variant TemplateRole::"+names[tag]+b" with 1 element"
    n = ins[cmp].operands[1].imm
    encoded = ins[first].operands[1].imm.to_bytes(n-2, "little")+ins[last].operands[1].imm.to_bytes(2, "little")
    assert encoded == field
    for pc in (lea, desc, cmp, first, last):
        show(ins[pc])
    print(field.decode(), label.decode())
    expected.update([field, label])


def compare_object(path):
    obj = ELFFile(path.open("rb"))
    found = set()
    pools = {}
    for rel in obj.iter_sections():
        if rel["sh_type"] != "SHT_RELA":
            continue
        section = obj.get_section(rel["sh_info"])
        code = "TemplateRole4read" in section.name and section.name.startswith(".text.")
        if not code and not section.name.startswith(".data.rel.ro"):
            continue
        buf = section.data()
        if code:
            print("fresh read size", len(buf), "target caller 843 (different inlining)")
            instructions = list(md.disasm(buf, 0))
        for r in rel.iter_relocations():
            sym = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
            if not isinstance(sym["st_shndx"], int):
                continue
            target = obj.get_section(sym["st_shndx"])
            if not target.name.startswith(".rodata"):
                continue
            off, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
            pos = sym["st_value"]+add
            if code:
                if kind != 2:
                    continue
                inst, = [i for i in instructions if i.address <= off < i.address+i.size]
                pos += inst.address+inst.size-off
                value = target.data()[pos:]
                if value in expected:
                    assert off == inst.address+inst.disp_offset
                    print(f"read+{off:x} R_X86_64_PC32 {add} {value.decode()}")
                    show(inst)
                    found.add(value)
            elif kind == 1:
                length, = struct.unpack_from("<Q", buf, off+8)
                value = target.data()[pos:pos+length]
                if value in expected or value in names:
                    print(f"data+{off:x} {buf[off:off+16].hex()} R_X86_64_64 {add} {value.decode()}")
                    if value in names:
                        pools.setdefault(section.name, {})[off] = value
                    else:
                        found.add(value)
    assert {16*j: v for j, v in enumerate(names)} in pools.values()
    assert found == expected


toolchain = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
assert "host: x86_64-unknown-linux-gnu" in toolchain
print(toolchain.splitlines()[0], "x86_64-unknown-linux-gnu")
with tempfile.TemporaryDirectory(dir="work") as tmp:
    args = ["-j2", "--offline", "--locked", "--manifest-path", "src/node115-oracle-outcome-kind/Cargo.toml",
            "--target-dir", tmp]
    cargo = ["cargo", "+1.95.0"]
    for feature in ([], ["--features", "json"]):
        result = subprocess.run(cargo+["test"]+args+feature+["--", "--test-threads=1"],
                                check=True, stdout=subprocess.PIPE, text=True)
        tests = [line for line in result.stdout.splitlines() if line.startswith("test ") and line.endswith(" ... ok")]
        assert len(tests) == (9 if feature else 6)
        print("json" if feature else "default", len(tests), "passed")
        if feature:
            print(*tests, sep="\n")
    subprocess.run(cargo+["rustc"]+args+["--release", "--features", "json", "--", "--emit=obj"],
                   env=dict(os.environ, CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true"), check=True)
    obj, = (Path(tmp)/"release/deps").glob("node115_oracle_outcome_kind-*.o")
    compare_object(obj)
print("PASS")
