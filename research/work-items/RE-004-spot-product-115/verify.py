"""Static comparison of the two pair-building callees of node #115 0x3d19aa0."""
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
h = runpy.run_path("research/work-items/RE-001-i3925-vaults-error-drop/verify.py")
u, d, objlib, compare = h["u"], h["d"], h["objlib"], h["compare"]
SPECS = {
    "combine": (0x46e0fe0, 310, [0xba, 0xdf, 0xf4]),
    "checked": (0x449bbc0, 385, [0x73, 0xa4, 0xd4, 0x10c, 0x126]),
}
GOT = {"_rjem_sdallocx": 0x64df4a0, "memcpy": 0x64df508}


def extract(directory):
    rows = {}
    for f in directory.glob("product.product.*.o"):
        obj = objlib.Object(f.read_bytes())
        for name, body, _, cie, cfi, lsda in u.object_frames(obj, {310, 385}):
            if name not in SPECS:
                continue
            assert name not in rows and lsda is None
            rels = [dict(offset=p, width=4, kind=k, symbol=s, addend=add)
                    for p, k, s, _, _, add in objlib.relocations(obj, ".text." + name)]
            rows[name] = dict(symbol=name, body=body.hex(), cie=cie.hex(), cfi=cfi.hex(), relocations=rels)
    assert rows.keys() == SPECS.keys(), rows.keys()
    return rows


def context(frames):
    elf = ELFFile(io.BytesIO(frames.image.blob))
    dyn = elf.get_section_by_name(".rela.dyn")
    # The direct relative relocation and the dynamic import have distinct roles.
    assert frames.image.relative()[GOT["_rjem_sdallocx"]] == 0x635de30
    slot, = [r for r in dyn.iter_relocations() if r["r_offset"] == GOT["memcpy"]]
    assert slot["r_info_type"] == 6 and slot["r_addend"] == 0
    assert elf.get_section(dyn["sh_link"]).get_symbol(slot["r_info_sym"]).name == "memcpy"
    start = 0x3d19aa0
    assert frames.get(start)["size"] == 1477
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = {a: (m, op) for a, _, m, op in cs.disasm_lite(frames.read(start, 1477), start)}
    for a, inst in {
        0x3d19df0: ("call", "0x46decb0"),
        0x3d19e00: ("call", "0x46e0fe0"),
        0x3d19e15: ("cmp", "rax, 2"),
        0x3d19fcf: ("call", "0x449bbc0"),
        0x3d19fdc: ("cmp", "rbx, 2"),
        0x3d19fe2: ("mov", "byte ptr [r14 + 8], 0x11"),
        0x3d19fe7: ("mov", "qword ptr [r14], 3"),
    }.items():
        assert code[a] == inst, code[a]
        print(hex(a), *inst)


def place(start, code, rels):
    out = bytearray(code)
    for r in rels:
        p = r["offset"]
        if p < 0 or p + 4 > len(out):
            raise ValueError('field offset outside body')
        assert r["addend"] == -4 and r["kind"] == 9 and out[p:p+4] == bytes(4)
        struct.pack_into("<i", out, p, GOT[r["symbol"]] - (start + p + 4))
    return out


def report(directory):
    rows = extract(directory / "first")
    assert rows == extract(directory / "second")
    frames = u.Frames(d.read_target(d.NODE.read_bytes()))
    context(frames)
    blob, records = b"", []
    for name, (a, n, offsets) in SPECS.items():
        native = frames.get(a)
        row = rows[name]
        body = bytes.fromhex(row["body"])
        assert native["size"] == n == len(body) and native["lsda"] is None
        assert u.compare(native, frames.read, bytes.fromhex(row["cie"]), bytes.fromhex(row["cfi"]), None) == 0
        target = frames.read(a, n)
        rels = row["relocations"]
        assert [r["offset"] for r in rels] == offsets
        assert [r["symbol"] for r in rels] == ["_rjem_sdallocx"] * (len(offsets)-1) + ["memcpy"]
        result = compare(body, target, rels)
        assert result["relocation_qualified"] and place(a, body, rels) == target
        for i in range(n):
            corrupt = bytearray(target)
            corrupt[i] ^= 1
            if compare(body, corrupt, rels)["relocation_qualified"]:
                assert place(a, body, rels) != corrupt
        print(name, hex(a), "raw", result["raw_equal_bytes"], "placed", n,
              "CFI equal, no LSDA, mutations rejected", n, "offsets", offsets)
        records.append(dict(row, start=a, end=a+n, fde=native["fde"], source_offset=len(blob),
                            source_body_sha256=sha256(body).hexdigest(), target_body_sha256=sha256(target).hexdigest(),
                            comparison=result))
        blob += body
    return blob, dict(target_sha256=d.SHA, got=GOT, records=records)


if __name__ == "__main__":
    print("RE-004 #115", d.SHA)
    blob, doc = report(Path(sys.argv[1]))
    for name, content in (("bodies.bin", blob), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if sys.argv[2:] == ["--write"]:
            (HERE / name).write_bytes(content)
        assert (HERE / name).read_bytes() == content
        print(name, sha256(content).hexdigest())
