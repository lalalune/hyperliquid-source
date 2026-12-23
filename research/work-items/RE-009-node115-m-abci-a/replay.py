# SPDX-License-Identifier: MIT
from pathlib import Path
import hashlib, json, struct, subprocess, sys, tempfile
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

if not __debug__:
    raise RuntimeError("run with assertions enabled")
here = Path(__file__).parent
prefix = here.resolve().relative_to(Path.cwd()).as_posix()
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
start, end = 0x3b84b90, 0x3b84ce5
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(target.read_bytes()) == digest
print("node115", digest)
# descriptor VA -> size, alignment, visit, constructor, source slot
tables = {
    0x6488430: (24, 8, 0x141b610, 0x141b600, 0),
    0x648cbb0: (20, 1, 0x44e7ed0, 0x44e7ec0, 2),
    0x6488548: (21, 1, 0x4514470, 0x4512a50, 3),
    0x648cbd8: (32, 8, 0x3c610f0, 0x3b83660, 5),
    0x648cc00: (32, 8, 0x47192f0, 0x459c900, 6),
}
destinations = [*tables, 0x41ae3e0]
with target.open("rb") as stream:
    elf = ELFFile(stream)
    def read(va, n):
        stream.seek(next(elf.address_offsets(va)))
        return stream.read(n)

    frame = elf.get_section_by_name(".eh_frame")
    loc = 0xe3ec78
    assert frame["sh_addr"] <= loc < frame["sh_addr"] + frame["sh_size"]
    length, cie, delta, size = struct.unpack("<IIiI", read(loc, 16))
    assert (length, loc+4-cie, loc+8+delta, size) == (24, 0xca6ed8, start, end-start)
    actual = read(start, size)
    ins = list(md.disasm(actual, start))
    assert sum(i.size for i in ins) == size and ins[-1].mnemonic == "ret"
    assert [i.mnemonic for i in ins if i.mnemonic not in ("mov", "lea", "add", "sub")] == ["call", "ret"]
    print(f"FDE {loc:#x} [{start:#x},{end:#x}) instructions={len(ins)} sha256={sha(actual)}")
    rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    parent = next(md.disasm(read(0x44e781e, 7), 0x44e781e))
    assert parent.mnemonic == "lea" and parent.address+parent.size+parent.disp == 0x648ccc8
    for addr, (n, align, visit, init, _) in {**tables, 0x648ccc8:(8,8,start,0x3b84b10,None)}.items():
        assert struct.unpack("<QQ", read(addr+8, 16)) == (n, align)
        assert (rel[addr+24], rel[addr+32]) == (visit, init)
        print(f"descriptor {addr:#x} layout={n}/{align} visit={visit:#x} init={init:#x}")

Path("work").mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir="work") as d:
    obj = Path(d)/"boxed.o"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--crate-type", "lib",
                    "-O", "--emit=obj", str(here/"boxed.rs"), "-o", str(obj)], check=True)
    with obj.open("rb") as stream:
        o = ELFFile(stream)
        syms = o.get_section_by_name(".symtab")
        sym, = syms.get_symbol_by_name("boxed_visit")
        assert sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
        section = o.get_section(sym["st_shndx"])
        built = section.data()
        assert len(built) == sym["st_size"] == size
        def home(r):
            return o.get_section(syms.get_symbol(r["r_info_sym"])["st_shndx"])
        def refs(s):
            return o.get_section_by_name(".rela"+s.name).iter_relocations()
        fields = []
        mask = set()
        for r, dest in zip(refs(section), destinations, strict=True):
            off, kind = r["r_offset"], r["r_info_type"]
            field = dict(offset=off, kind=kind, addend=r["r_addend"], destination=hex(dest))
            assert r["r_addend"] == -4
            site, = [i for i in ins if i.address+i.size == start+off+4]
            h = home(r)
            if dest in tables:
                assert kind == 2 and site.mnemonic == "lea" and site.disp_size == 4
                assert h.name.startswith(".data.rel.ro.") and len(h.data()) == 40
                assert struct.unpack_from("<QQ", h.data(), 8) == tables[dest][:2]
                apply, init = refs(h)
                assert (apply["r_offset"], init["r_offset"]) == (24,32)
                assert "initial" in home(init).name and "apply" in home(apply).name
                # Identify both same-layout map fields by the argument to dispatch.
                arg = list(md.disasm(home(apply).data(), 0))[-2]
                slot = tables[dest][-1]
                assert arg.op_str == (f"edi, {slot}" if slot else "edi, edi")
                field["role"] = f"child_{slot}"
            else:
                assert kind == 4 and site.mnemonic == "call" and site.imm_size == 4
                assert "boxed5seven" in h.name
                field["role"] = "seven"
            fields.append(field)
            mask.update(range(off,off+4))
            print(f"+{off:#x} kind={kind} addend=-4 {field['role']} -> {dest:#x}")

def compare(body):
    assert len(body) == len(built), "extent"
    diffs = [i for i, (a,b) in enumerate(zip(body,built)) if a != b]
    assert set(diffs) <= mask, "code"
    for field, dest in zip(fields, destinations):
        off = field["offset"]
        assert start+off+4+struct.unpack_from("<i",body,off)[0] == dest, field["role"]
    return diffs

diffs = compare(actual)
print("object", sha(built), "raw differences", diffs)
print(f"raw={size-len(diffs)}/{size} outside relocations={size-len(mask)}/{size-len(mask)}")
for off, reason in [(0x21,"code"), (0x76,"child_5"), (0x149,"seven"), (None,"extent")]:
    bad = bytearray(actual)
    if off is None:
        bad.pop()
    else:
        bad[off] ^= 1
    try:
        compare(bad)
    except AssertionError as e:
        assert str(e) == reason
        print("rejected", reason, hex(off) if off else "truncation")
    else:
        raise AssertionError("accepted corruption")

row = dict(id="node115-abci-boxed-seven-3b84b90", label="Boxed seven-child state-root visitor (0x3b84b90)",
           component="abci", target="node115", start=start, end=end, target_body_sha256=sha(actual),
           source=dict(path=prefix+"/body.bin", encoding="binary", offset=0, length=size, body_sha256=sha(built)),
           source_kind="Independent Rust 1.95.0 layout model",
           boundary_basis="Complete #115 FDE 0xe3ec78 and whole boxed_visit STT_FUNC",
           evidence=prefix+"/offline.log", relocations=dict(path=prefix+"/fields.json", pointer=["fields"]))
def encoded(value):
    return (json.dumps(value, indent=2)+"\n").encode()
for name, data in [("body.bin",built), ("fields.json",encoded(dict(fields=fields))),
                   ("candidate.json",encoded(dict(schema_version=1,windows=[row])))]:
    if sys.argv[1:] == ["--record"]:
        (here/name).write_bytes(data)
    else:
        assert (here/name).read_bytes() == data, name
