"""Offline RE-002 #3929, run from repository root."""
import csv
import hashlib
import io
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

here = Path(__file__).resolve().parent
prior = here.parent
zf = prior / "RE-002-node115-zforks-thinlto-byte-matches"
hs = prior / "RE-002-i3929-harness-small-fde-census"
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha(data):
    return hashlib.sha256(data).hexdigest()


blob = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(blob) == digest
print("RE-002 #3929 node115", digest)
elf = ELFFile(io.BytesIO(blob))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
regions = [elf.get_section_by_name(n) for n in
           (".text", ".rodata", ".eh_frame", ".data.rel.ro", ".got")]


def read(a, n):
    for s in regions:
        i = a - s["sh_addr"]
        if 0 <= i <= s["sh_size"] - n:
            p = i + s["sh_offset"]
            return blob[p:p+n]
    raise ValueError(hex(a))


rel = {a: t for a, kind, t in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data()) if kind == 8}
with open("work/index/node-115-fde.tsv") as stream:
    index = {int(r["start_va"], 16): (int(r["end_va"], 16), int(r["fde_va"], 16))
             for r in csv.DictReader(stream, delimiter="\t")}


def body(a):
    end, fde = index[a]
    # #115 .eh_frame FDE initial_location is signed PC-relative sdata4.
    delta, size = struct.unpack("<iI", read(fde+8, 8))
    assert fde+8+delta == a and end == a+size
    data = read(a, size)
    ins = list(md.disasm(data, a))
    assert sum(i.size for i in ins) == size
    return data, ins


def rip(i):
    assert any(o.type == capstone.CS_OP_MEM and o.mem.base == X86_REG_RIP
               for o in i.operands)
    return i.address + i.size + i.disp


def edge(i):
    assert i.operands[0].type == capstone.CS_OP_IMM
    return i.operands[0].imm


def reachable(ins, start):
    by = {i.address: i for i in ins}
    pending, seen = [start], set()
    while pending:
        a = pending.pop()
        if a in seen or a not in by:
            continue
        seen.add(a)
        i = by[a]
        if i.mnemonic.startswith("j") and i.operands[0].type == capstone.CS_OP_IMM:
            pending.append(edge(i))
        if i.mnemonic not in ("jmp", "ret", "ud2", "int3"):
            pending.append(a+i.size)
    return seen


def source(folder, name, a, data, offsets):
    rows = json.loads((folder / name).read_text())["records"]
    row, = [r for r in rows if r["start"] == a]
    p = row["source_offset"]
    src = (folder / "bodies.bin").read_bytes()[p:p+len(data)]
    assert sha(src) == row["source_body_sha256"]
    assert sha(data) == row["target_body_sha256"]
    diff = [i for i, (x, y) in enumerate(zip(src, data)) if x != y]
    assert diff and all(any(o <= i < o+4 for o in offsets) for i in diff)
    print(hex(a), "prior", sha(src), "raw differences", diff)
    return src


def probe():
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust+["-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp) / "probe.o"
        subprocess.run(rust + ["--edition", "2021", "-O", "--crate-type", "lib",
                               "--emit=obj", str(here/"probe.rs"), "-o", str(out)], check=True)
        obj = ELFFile(io.BytesIO(out.read_bytes()))
    poll, = [s for s in obj.iter_sections() if s.name.startswith(".text._ZN5probe7failure")]
    display, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and "SchemeMismatch" in s.name]
    rs = list(obj.get_section_by_name(".rela"+poll.name).iter_relocations())
    assert [(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in rs] == [
        (35, 2, -4), (46, 9, -4), (52, 9, -4)]
    for r, suffix in zip(rs[1:], ("async_fn_resumed", "async_fn_resumed_panic")):
        assert obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"]).name.endswith(suffix)
    print("probe poll", poll.data().hex(), "Display", display.data().hex())
    return poll.data(), display.data()


def panic_calls(data, addr):
    ins = list(md.disasm(data, addr))
    calls = [i for i in ins if i.mnemonic == "call"]
    assert len(calls) == 2
    for i, msg in zip(calls, (b"completion", b"panicking")):
        target = rel[rip(i)]
        _, stub = body(target)
        text = b"`async fn` resumed after " + msg
        assert read(rip(stub[3]), len(text)) == text, "wrong resume panic"
        assert stub[4].operands[1].imm == len(text)*2+1
        assert rel[rip(stub[5])] == 0x1680e80
        print(hex(i.address), hex(rip(i)), hex(target), text.decode())


def check(caller, err, normal):
    data, code = body(caller)
    print("caller", hex(caller), len(data), sha(data))
    # Find both vtable materializations and the shared return.
    e, n = [j for j, i in enumerate(code) if i.mnemonic == "lea" and i.op_str.startswith("rdx, [rip")
            and rip(i) in (err, normal)]
    assert rip(code[e]) == err and rip(code[n]) == normal
    join = code[n+1]
    assert edge(code[e+1]) == join.address and join.op_str == "rax, r14"
    assert any(i.mnemonic == "ret" and i.address in reachable(code, join.address) for i in code)
    # The two tests of the connector flag converge on the same error block.
    f, g = [j for j, i in enumerate(code) if i.mnemonic == "cmp" and i.op_str == "byte ptr [r14 + 0x18], 0"]
    assert code[f+1].mnemonic == "jne" and edge(code[f+1]) == code[g+2].address
    assert code[g+1].mnemonic == "je" and edge(code[g+1]) == edge(code[g-1]) == code[f+3].address
    assert code[g-1].mnemonic == "je" and code[g-2].mnemonic == "sete"
    assert read(rip(code[g-8]), 5) == b"https"
    assert code[g-7].operands[1].imm.to_bytes(4, "little") + bytes([code[g-4].operands[1].imm]) == b"https"
    assert code[e].address in reachable(code, code[g+2].address)
    assert code[n].address in reachable(code, code[f+3].address)
    assert {code[f].address, code[g].address} <= reachable(code, caller)
    for i in code[f-3:e+2] + code[n:n+2]:
        print(f"{i.address:x} {i.mnemonic} {i.op_str}")
    error_type = rip(code[g+3])
    assert rel[error_type+32] == 0x2e9a640
    print("error vtable", hex(error_type), "Display", hex(rel[error_type+32]))
    assert code[g+6].op_str == "edi, 0x18"
    for vt, size, line in ((err, 24, 142), (normal, 296, 127)):
        assert struct.unpack("<QQ", read(vt+8, 16)) == (size, 8)
        poll = rel[vt+24]
        raw, ins = body(poll)
        print("vtable", hex(vt), size, "drop", hex(rel[vt]), "poll", hex(poll), len(raw))
        uses = [i for i in ins if i.mnemonic == "lea" and i.op_str.startswith("rdi, [rip")
                and rel.get(rip(i)) == 0x43ab2d]
        assert len(uses) == (1 if line == 142 else 2)
        for i in uses:
            loc = rip(i)
            assert struct.unpack("<QII", read(loc+8, 16)) == (36, line, 30 if line == 142 else 19)
            print(hex(i.address), "Location", hex(loc), line)
        if line == 142:
            assert source(zf, "records.json", poll, raw, (35, 46, 52)) == compiled
            panic_calls(raw, poll)
            bad = bytearray(raw)
            struct.pack_into("<i", bad, 46, 0x64e1360-(poll+50))
            try:
                panic_calls(bytes(bad), poll)
            except AssertionError as exc:
                assert str(exc) == "wrong resume panic"
                print("rejected redirected completion call")
            else:
                raise AssertionError("corrupt GOT displacement accepted")


assert read(0x43ab2d, 36) == b"z_forks/hyper-tls-fork/src/client.rs"
compiled, fmt = probe()
raw, display = body(0x2e9a640)
source(hs, "census.json", 0x2e9a640, raw, (14,))
assert len(fmt) == 21 and len(raw) == 25
message = read(rip(display[3]), display[4].operands[1].imm)
assert message == b"https required but URI was not https"
print("Display mismatch 21 vs 25", raw.hex(), hex(rip(display[3])), message)
for triple in ((0x15d0660, 0x6401018, 0x6400f80),
               (0x16d7df0, 0x640a6b8, 0x640a620),
               (0x294f1a0, 0x6440e00, 0x6440d68)):
    check(*triple)


def compare_normal():
    folder = prior / "RE-002-i3929-harness-same-extent-census"
    addr = 0x16d82c0
    row, = [r for r in json.loads((folder/"census.json").read_text())["records"]
            if r["start"] == addr]
    target, ins = body(addr)
    p = row["source_offset"]
    src = (folder/"bodies.bin").read_bytes()[p:p+row["source_body_len"]]
    assert sha(src) == row["source_body_sha256"] and sha(target) == row["target_body_sha256"]
    assert len(src) == len(target) == 2065
    mask = {r["offset"]+j for r in row["relocations"] for j in range(r["width"])}
    diff = {k for k, (a, b) in enumerate(zip(src, target)) if a != b}
    remaining = diff - mask
    print("normal", hex(addr), sha(src), sha(target), "raw differences", len(diff),
          "masked bytes", len(mask), "remaining", sorted(remaining))
    assert len(diff) == 189 and len(remaining) == 5
    changed = []
    for a, b in zip(md.disasm(src, addr), ins, strict=True):
        assert (a.address, a.mnemonic, a.size) == (b.address, b.mnemonic, b.size)
        start = a.address-addr
        if remaining.intersection(range(start, start+a.size)):
            print(hex(a.address), a.bytes.hex(), a.mnemonic, a.op_str,
                  "->", b.bytes.hex(), b.mnemonic, b.op_str)
            changed.append(start)
    assert changed == [0x235, 0x23f, 0x456, 0x4bd, 0x51d]


compare_normal()
inv = json.loads((prior/"RE-002-node115-vendor-inventory/inventory.json").read_text())
prov = json.loads((prior/"RE-002-build-provenance/provenance-115.json").read_text())
assert inv["target"]["sha256"] == prov["sha256"] == digest
assert {"directory": "hyper-tls-fork", "source_files": ["src/client.rs"]} in inv["forks"]
fact, = [r for r in prov["facts"] if r["value"] == "hyper-tls-fork"]
assert fact["evidence"]["file_offset"] == "0x43ab2d"
print("PASS inventory and provenance")
