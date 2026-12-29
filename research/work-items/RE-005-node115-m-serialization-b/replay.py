"""From repository root. Both ELF files are data only."""
import csv
import hashlib
import json
from pathlib import Path
from struct import pack, unpack, iter_unpack
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")
sys.path.insert(0, "tools")
from byte_progress import compare_data

P = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
W = Path("work/msb")
subprocess.run(["bash", P / "build.sh"], check=True)
digest = lambda b: hashlib.sha256(b).hexdigest()
target = Path("artifacts/node/115/hl-node")
sha = digest(target.read_bytes())
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = ELFFile(target.open("rb"))
link = ELFFile((W / "probe").open("rb"))
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
log = ["node115 " + sha]
fde = {int(row["start_va"], 16): int(row["size"]) for row in csv.DictReader(
    open("work/index/node-115-fde.tsv"), delimiter="\t")}


def read(elf, sec, va, n):
    s = elf.get_section_by_name(sec)
    off = va - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - n
    elf.stream.seek(s["sh_offset"] + off)
    return elf.stream.read(n)


def refs(body, va):
    ins = list(md.disasm(body, va))
    assert sum(i.size for i in ins) == len(body)
    return [(i.address, i.disp_offset, i.mnemonic, i.address+i.size+i.disp)
            for i in ins if i.disp_size == 4 and any(
                op.mem.base == X86_REG_RIP for op in i.operands if op.type == 3)]


def relas(elf):
    s = elf.get_section_by_name(".rela.dyn")
    assert s["sh_entsize"] == 24
    return [(s["sh_addr"]+24*i, slot, info, ptr)
            for i, (slot, info, ptr) in enumerate(iter_unpack("<QQq", s.data()))]


def symbol(part):
    sym, = [x for x in link.get_section_by_name(".symtab").iter_symbols()
            if part in x.name and x["st_size"]]
    return sym["st_value"], sym["st_size"]


def equal(a, b):
    if a != b:
        raise ValueError("different data")


def reject(label, a, b):
    try:
        equal(a, b)
    except ValueError:
        log.append("reject " + label)
        return
    raise AssertionError(label)


# Independent role anchors from the registered cross-CGU decoder inventory.
roles = [
    ("u64", 0x2cd7ac0, 0x58225c0, 0x935c24),
    ("u32", 0x2cd79c0, 0x5822490, 0x935c14),
    ("usize", 0x2cd7bb0, 0x5822710, 0x935c34),
]
helper = 0x5822700
rela = relas(node)
dynamic = {s: (i, d) for _, s, i, d in rela}
lr = relas(link)
got = link.get_section_by_name(".got")
assert len(lr) == 6 and got["sh_size"] == 48
assert [x[1] for x in lr] == list(range(got["sh_addr"], got["sh_addr"]+48, 8))
slots = {}
mapping = {}
for t, caller, slow, table in roles:
    v, n = symbol("varint_decode_"+t+"_slow")
    h, m = symbol("invalid_varint_discriminant" + dict(u32="m", u64="y", usize="j")[t])
    assert (n, m) == (fde[slow], fde[helper])
    mapping[v] = slow
    mapping[h] = helper
    probe, = link.get_section_by_name(".symtab").get_symbol_by_name("probe_"+t)
    a, size = probe["st_value"], probe["st_size"]
    src = refs(read(link, ".text", a, size), a)
    dst = refs(read(node, ".text", caller, fde[caller]), caller)
    calls = [(ip, x) for ip, _, op, x in dst if op == "call"]
    pair = list(dict.fromkeys(x for _, x in calls))
    assert len(pair) == 2 and pair[1] == pair[0]+8
    assert [op for _, _, op, _ in src] == ["mov", "mov"]
    slots[t] = ([x for _, _, _, x in src], pair)
    log.append(f"{t} caller " + " ".join(f"{ip:#x}->{x:#x}" for ip,x in calls))
assert len(mapping) == 4
equal(read(link, ".text", h, m), read(node, ".text", helper, m))
log.append(f"folded helper {h:#x}->{helper:#x} {m}B " + read(link, ".text", h, m).hex())
assert {x for _, x, _, d in rela if d in mapping.values()} == {
    x for _, pair in slots.values() for x in pair}
rows, records, data = [], [], bytearray()


def candidate(t, sec, addr, body):
    captured = read(node, sec, addr, len(body))
    equal(body, captured)
    compare_data(bytes(body), captured, [], dynamic, addr)
    rows.append(dict(id=f"node115-serialization-{t}-{addr:x}", component="serialization",
        target="node115", section=sec, address=addr, size=len(body),
        label=f"{t} slow decoder and discriminant helper {sec} pair",
        source_kind="rustc 1.95.0 and rust-lld PIE, RELA addresses placed by role",
        boundary_basis="Two consecutive complete Elf64_Rela records for a decoder GOT pair",
        target_body_sha256=digest(body), evidence=str(P/"offline.log"), relocations=None,
        source=dict(path=str(P/"placed.bin"), encoding="binary", offset=len(data),
                    length=len(body), body_sha256=digest(body))))
    data.extend(body)


for t, caller, slow, table in roles:
    src, dst = slots[t]
    v, n = symbol("varint_decode_"+t+"_slow")
    raw = read(link, ".got", src[0], 16)
    assert src[1] == src[0]+8 and raw == bytes(16)
    fields = []
    placed = bytearray()
    for i, (s, d) in enumerate(zip(src, dst)):
        (loc, _, info, ptr), = [r for r in lr if r[1] == s]
        assert info == 8 and mapping[ptr] == [slow, helper][i]
        (va, _, _, _), = [r for r in rela if r[1] == d]
        if not i:
            start = va
        assert va == start+24*i
        predicted = pack("<QQq", d, info, mapping[ptr])
        equal(predicted, read(node, ".rela.dyn", va, 24))
        placed.extend(predicted)
        fields.append(dict(offset=8*i, width=8, kind=info, addend=mapping[ptr]))
        log.append(f"{t} RELA {loc:#x} {s:#x} {info} {ptr:#x} -> {va:#x} {predicted.hex()}")
    equal(raw, read(node, ".got", dst[0], 16))
    records.append(dict(integer=t, linked=src, target=dst, raw=raw.hex(), fields=fields))
    try:
        compare_data(raw, raw, fields, dynamic, dst[0])
    except ValueError as error:
        assert str(error) == "No comparable non-relocation data bytes"
        log.append(f"{t} GOT evidence only: {error}")
    else:
        raise AssertionError("review GOT eligibility")
    candidate(t, ".rela.dyn", start, placed)
    reject(t+" adjacent record", placed, read(node, ".rela.dyn", start+24, 48))
    reject(t+" swapped addends", placed, placed[:16]+placed[40:]+placed[24:40]+placed[16:24])
    reject(t+" GOT bit", raw, bytes([1])+raw[1:])
    # Replay every RIP field. The defining CGU shares the u32 helper slot.
    body = read(link, ".text", v, n)
    target_body = read(node, ".text", slow, n)
    rebuilt = bytearray(body)
    uses = refs(body, v)
    assert [u[2] for u in uses] == ["lea"]+["call"]*(3 if t=="u32" else 2)
    for ip, off, op, x in uses:
        if op == "lea":
            labels = [x+delta-v for delta in unpack("<4i", read(link, ".rodata", x, 16))]
            assert all(0 <= q < n for q in labels)
            jt = pack("<4i", *(slow+q-table for q in labels))
            equal(jt, read(node, ".rodata", table, 16))
            reject(t+" neighboring table", jt, read(node, ".rodata", table+(-16 if t=="usize" else 16),16))
            dest = table
        else:
            assert x == src[1]
            dest = slots["u32"][1][1]
        pos = ip-v+off
        rebuilt[pos:pos+4] = pack("<i", dest-(slow+pos+4))
    equal(rebuilt, target_body)
    log.append(f"{t} {v:#x}->{slow:#x} {n}B raw_diff={sum(a!=b for a,b in zip(body,target_body))} "
               f"placed_diff=0 helper_slot={dst[1]:#x}->{dest:#x} table={table:#x} "
               f"labels={labels} sha256={digest(rebuilt)}")
    reject(t+" wrong same-body alias", rebuilt, rebuilt[:pos]+pack("<i",slots["usize"][1][1]-(slow+pos+4))+rebuilt[pos+4:])
    if n == 316:
        other = 0x5822710 if t == "u64" else 0x58225c0
        reject(t+" adjacent equal-size decoder", rebuilt, read(node, ".text", other, n))
    reject(t+" body bit", rebuilt, bytes([rebuilt[0]^1])+rebuilt[1:])

for file in [Path("research/data-windows.json"), *Path("research/data-windows").glob("*.json")]:
    for r in json.loads(file.read_text(encoding="utf-8")).get("data_windows", []):
        for _, pair in slots.values():
            assert r["address"]+r["size"] <= pair[0] or pair[0]+16 <= r["address"], file
        for c in rows:
            if r == c:
                continue
            assert r["address"]+r["size"] <= c["address"] or c["address"]+c["size"] <= r["address"], file
log.append("6 previously uncovered slots 48B + 6 RELA 144B; reused bodies 939B and tables 48B")
files = {"placed.bin":data, "offline.log":("\n".join(log)+"\n").encode(),
         "records.json":(json.dumps(records,indent=2)+"\n").encode(),
         "candidates.json":(json.dumps(rows,indent=2)+"\n").encode()}
for name, content in files.items():
    if sys.argv[1:] == ["--write"]:
        (P/name).write_bytes(content)
    else:
        equal((P/name).read_bytes(),content)
print(log[-1])
