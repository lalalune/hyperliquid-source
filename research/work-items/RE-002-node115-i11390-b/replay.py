# SPDX-License-Identifier: MIT
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("requires assertions")
P = Path(__file__).parent.relative_to(Path.cwd())
D = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
A = 0x155fa60
node = Path("artifacts/node/115/hl-node")
sha = lambda data: hashlib.sha256(data).hexdigest()
assert sha(node.read_bytes()) == D
print("RE-002 #11390", D, "python3", P / "replay.py")
with open("work/index/node-115-fde.tsv") as h:
    rows = {int(r["start_va"], 16): r for r in csv.DictReader(h, delimiter="\t")
            if r["start_va"] in ("0x155fa60", "0x15b8e40", "0x635de30")}
assert int(rows[A]["end_va"], 16) == A + 115
assert int(rows[A]["lsda_va"], 16) == 0x17a138

with node.open("rb") as h:
    elf = ELFFile(h)
    def read(va, size):
        off, = elf.address_offsets(va, size)
        h.seek(off)
        return h.read(size)

    def rip(va, opcode):
        op, disp = struct.unpack("<2si", read(va, 6))
        assert op == opcode
        return va + 6 + disp

    fde = int(rows[A]["fde_va"], 16)
    start_delta, size, aug, lsda_delta = struct.unpack("<iIBi", read(fde + 8, 13))
    assert fde + 8 + start_delta == A and size == 115
    assert aug == 4 and fde + 17 + lsda_delta == 0x17a138
    body = read(A, 115)
    lsda = read(0x17a138, 12)
    assert int(rows[0x15b8e40]["end_va"], 16) == 0x15b8fc4
    assert rip(0x15b8e7b, b"\xff\x15") == 0x64e1198
    slots = {r["r_offset"]: r["r_addend"] for r in
             elf.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"] == 8}
    assert slots[0x64e1198] == A and slots[0x64df4a0] == 0x635de30
    assert int(rows[0x635de30]["size"]) == 165
    assert sha(read(0x635de30, 165)) == "714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61"
    plt = elf.get_section_by_name(".rela.plt")
    resume, = [r for r in plt.iter_relocations() if r["r_offset"] == rip(0x63f0a50, b"\xff\x25")]
    assert resume["r_info_type"] == 7
    assert elf.get_section(plt["sh_link"]).get_symbol(resume["r_info_sym"]).name == "_Unwind_Resume"
    print("caller 15b8e7b -> 64e1198 -> 155fa60; sdallocx 64df4a0 -> 635de30; resume PLT 63f0a50")

with tempfile.TemporaryDirectory(dir="work") as tmp:
    subprocess.run(["rustc", "+1.95.0", "-O", "-Clto=thin", "-Csave-temps",
                    "-Clinker=true", str(P / "probe.rs"), "--out-dir", tmp], check=True)
    obj, = sorted(Path(tmp).glob("probe.probe.*.rcgu.o"))
    with obj.open("rb") as h:
        elf = ELFFile(h)
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name("dispatch")
        section = elf.get_section(sym["st_shndx"])
        raw = section.data()
        assert section.name == ".text.dispatch" and sym["st_info"]["type"] == "STT_FUNC"
        assert sym["st_value"] == 0 and sym["st_size"] == len(raw) == len(body)
        table = elf.get_section_by_name(".gcc_except_table.dispatch").data()
        rel = elf.get_section_by_name(".rela.text.dispatch")
        symbols = elf.get_section(rel["sh_link"])
        fields = [dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                       addend=r["r_addend"], symbol=symbols.get_symbol(r["r_info_sym"]).name)
                  for r in rel.iter_relocations()]
assert [(r["offset"], r["kind"], r["symbol"], r["addend"]) for r in fields] == [
    (52, 9, "_rjem_sdallocx", -4), (103, 9, "_rjem_sdallocx", -4),
    (111, 4, "_Unwind_Resume", -4)]
linked = bytearray(raw)
for r in fields:
    pos = r["offset"]
    dest = {"_rjem_sdallocx": 0x64df4a0, "_Unwind_Resume": 0x63f0a50}[r["symbol"]]
    struct.pack_into("<i", linked, pos, dest + r["addend"] - (A + pos))
diff = [i for i in range(len(raw)) if raw[i] != body[i]]
print("target", body.hex(), "object", raw.hex(), "LSDA", table.hex(), "raw differences", diff)
assert len(diff) == 12

def compare(code, cleanup):
    return code == linked and cleanup == table

assert compare(body, lsda)
for i in (13, 52, 103, 111):
    changed = bytearray(body)
    changed[i] ^= 1
    assert not compare(changed, lsda)
    print("rejected text flip", i)
changed = bytearray(lsda)
changed[6] ^= 1
assert not compare(body, changed)
print("rejected LSDA landing-pad flip; 103/115 raw, 115/115 resolved, 12/12 LSDA")

record = dict(target_sha256=D, relocations=fields, raw_difference_offsets=diff,
              lsda=table.hex(), resolved_sha256=sha(linked))
row = dict(id="node115-i11390-box-dispatch-155fa60", component="foundation",
           dependency="rust-alloc", target="node115", start=A, end=A+115,
           label="Box dyn FnOnce dispatch with jemalloc cleanup in std thread path",
           target_body_sha256=sha(body), evidence=str(P/"record.json"),
           source=dict(path=str(P/"dispatch.bin"), encoding="binary", offset=0,
                       length=len(raw), body_sha256=sha(raw)),
           source_kind="Rust 1.95.0 ThinLTO probe.rs dispatch",
           boundary_basis="Complete #115 FDE and post-LTO STT_FUNC",
           relocations=dict(path=str(P/"record.json"), pointer=["relocations"]))
for name, value in [("dispatch.bin", raw), ("record.json", record),
                    ("candidate.json", dict(schema_version=1, windows=[row]))]:
    data = value if isinstance(value, bytes) else (json.dumps(value, indent=2)+"\n").encode()
    if sys.argv[1:] == ["--record"]:
        (P/name).write_bytes(data)
    else:
        assert (P/name).read_bytes() == data
