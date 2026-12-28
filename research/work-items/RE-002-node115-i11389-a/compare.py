"""Compare the compiler body after symbol-based placement, without a byte mask."""
import csv
import hashlib
import json
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run with assertions enabled")
deps, out = map(Path, sys.argv[1:])
packet = Path("research/work-items/RE-002-node115-i11389-a")
start, end = 0x52f88e0, 0x52f8b84
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
literal = b"expected i8 and bytes"
# Existing helper assignments from RE-004-fees-rate-tuple and the sysroot registry.
links = {"write_f64": 0x4e380c0, "SerializeTuple$GT$3end": 0x5324f50,
         "finish_grow": 0x5963650, "do_reserve_and_handle": 0x5963a10}
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(va, size):
    node.stream.seek(next(node.address_offsets(va, size)))
    return node.stream.read(size)


def extract():
    for obj in sorted(deps.glob("feeprobe.feeprobe.*.rcgu.o")):
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            table = elf.get_section_by_name(".symtab")
            for fn in table.iter_symbols():
                if fn["st_info"]["type"] != "STT_FUNC" or "6encode3fee17h" not in fn.name:
                    continue
                section = elf.get_section(fn["st_shndx"])
                raw = section.data()
                assert fn["st_value"] == 0 and fn["st_size"] == len(raw)
                rela = elf.get_section_by_name(".rela" + section.name)
                refs = []
                for r in rela.iter_relocations():
                    sym = table.get_symbol(r["r_info_sym"])
                    pos, kind = r["r_offset"], r["r_info_type"]
                    assert r["r_addend"] == -4 and raw[pos:pos+4] == bytes(4)
                    if kind == 2:
                        assert elf.get_section(sym["st_shndx"]).data()[sym["st_value"]:] == literal
                        label, va = "error_literal", 0x9205ed
                    else:
                        assert kind == 4 and raw[pos-1] == 0xe8
                        (label,) = [k for k in links if k in sym.name]
                        va = links[label]
                    refs.append(dict(offset=pos, kind=kind, addend=-4, width=4,
                                     label=label, destination=va))
                yield raw, refs


def place(data, refs):
    result = bytearray(data)
    for r in refs:
        pos = r["offset"]
        struct.pack_into("<i", result, pos, r["destination"] + r["addend"] - start - pos)
    return bytes(result)


node = ELFFile(open("artifacts/node/115/hl-node", "rb"))
node.stream.seek(0)
assert hashlib.file_digest(node.stream, "sha256").hexdigest() == digest
with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}
assert int(index[start]["end_va"], 16) == end
fde = int(index[start]["fde_va"], 16)
delta, size = struct.unpack("<iI", read(fde+8, 8))
assert fde == 0xf6643c and fde + 8 + delta == start and size == end-start
assert all(a in index for a in links.values())
assert read(0x9205ed, len(literal)) == literal
caller = 0x5496770
ops = {i.address: i for i in md.disasm(read(caller, int(index[caller]["size"])), caller)}
call, lea = ops[0x549686f], ops[0x5496858]
assert call.mnemonic == "call" and call.operands[0].imm == start
assert lea.mnemonic == "lea" and lea.address + lea.size + lea.disp == 0x929be6
assert ops[0x5496867].operands[1].imm == 15 and read(0x929be6, 15) == b"FeeRateMapSerde"
(raw, refs), = extract()
target = read(start, size)
assert len(raw) == size and len(refs) == 11
placed = place(raw, refs)
assert placed == target
ins = list(md.disasm(placed, start))
assert sum(i.size for i in ins) == size
assert {i.address+1-start for i in ins if i.mnemonic == "call"} == {
    r["offset"] for r in refs if r["kind"] == 4}
log = [f"RE-002 #11389 node115 {digest}", f"bash {packet}/replay.sh",
       f"caller={call.address:#x} FeeRateMapSerde FDE={fde:#x} [{start:#x},{end:#x})",
       f"old=487 raw={len(raw)} instructions={len(ins)} raw_equal={sum(a==b for a,b in zip(raw,target))} placed_equal={size}",
       f"object_sha256={sha(raw)} placed_sha256={sha(placed)}"]
for r in refs:
    pos = r["offset"]
    log.append(f"+{pos:#05x} kind={r['kind']} {r['label']} {r['destination']:#x} "
               f"{raw[pos:pos+4].hex()} -> {placed[pos:pos+4].hex()}")
    wrong = [dict(x, destination=x["destination"]+8) if x is r else x for x in refs]
    assert place(raw, wrong) != target
for pos in range(size):
    changed = bytearray(target)
    changed[pos] ^= 1
    assert placed != changed
assert placed != target[:-1]
log.append("rejected 11 misplacements (+8), 676 single-bit mutations, truncation")
row = dict(id="node115-fees-rate-tuple-52f88e0", target="node115", component="fees",
           dependency="vendored-crates", label="FeeRateMapSerde borrowed fallible tuple specialization",
           start=start, end=end, target_body_sha256=sha(target),
           source_kind="Independent Rust specialization with rmp-serde 1.3.0, placed ELF relocations",
           boundary_basis="Complete #115 FDE and equal post-ThinLTO STT_FUNC",
           source=dict(path=str(packet/"placed.bin"), encoding="binary", offset=0,
                       length=size, body_sha256=sha(placed)), evidence=str(packet/"README.md"))
(out/"candidate.json").write_text(json.dumps({"windows":[row], "fields":refs}, indent=2)+"\n", encoding="utf-8")
(out/"raw.bin").write_bytes(raw)
(out/"placed.bin").write_bytes(placed)
(out/"offline.log").write_text("\n".join(log)+"\n", encoding="utf-8")
print(*log, sep="\n")
