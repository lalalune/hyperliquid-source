"""RE-006 #3915. Outer account tree transition, static #115 replay."""
from pathlib import Path
import io
import json
import struct
import subprocess
import sys

import cursor as c
from cursor import check, r

HERE = Path(__file__).resolve().parent
PATHS = [(0x5a10560, 0x4ddfdc0, 0x5b7e600, 0x5b196a0),
         (0x5a10250, 0x4dddf70, 0x5b99360, 0x5b18710)]
NEXT = 0x51df810
DROP = 0x5250d70


class Target:
    def __init__(self):
        self.data = Path("artifacts/node/115/hl-node").read_bytes()
        assert r.digest(self.data) == r.SHA
        self.elf = r.ELFFile(io.BytesIO(self.data))
        self.frames = {f["start"]: f for f in r.fde_extents.eh_frame_records(self.data)[1]}

    def read(self, a, n, section=".text"):
        s = self.elf.get_section_by_name(section)
        i = a - s["sh_addr"]
        assert 0 <= i < i+n <= s["sh_size"]
        i += s["sh_offset"]
        return self.data[i:i+n]

    def edge(self, start, off, dest):
        assert start + off + 5 <= self.frames[start]["end"] and dest in self.frames
        code = self.read(start+off, 5)
        assert code == b"\xe8" + struct.pack("<i", dest-start-off-5)
        return [start+off, code.hex(), dest]


def placed(t, objects, name, a, dests):
    elf, raw, refs = c.cursor_object(objects, name)
    f = t.frames[a]
    code = t.read(a, f["end"]-a)
    assert len(code) == len(raw)
    out = bytearray(raw)
    fields = []
    for (rel, sym), dest in zip(refs, dests, strict=True):
        k, i = rel["r_info_type"], rel["r_offset"]
        assert k in (2, 4, 9) and rel["r_addend"] == -4 and out[i:i+4] == bytes(4)
        label = sym.name
        if k == 2:
            label = elf.get_section(sym["st_shndx"]).name
            assert not sym["st_value"] and label.startswith(".data.rel.ro.")
        if k == 4:
            assert raw[i-1] == 232 and (dest in t.frames or dest == 0x63f0a50)
        fields.append([i, k, -4, label, dest])
        struct.pack_into("<i", out, i, dest-a-i-4)
    assert out == code
    for i in range(len(code)):
        bad = out.copy()
        bad[i] ^= 1
        assert bad != code
    for i, *_, dest in fields:
        bad = out.copy()
        struct.pack_into("<i", bad, i, dest+8-a-i-4)
        assert bad != code
    diff = [i for i, (x,y) in enumerate(zip(raw, code)) if x != y]
    print(hex(a), "raw", len(raw)-len(diff), "placed", len(code), "fields", len(fields))
    return dict(frame=f, symbol=name, raw=raw.hex(), target=code.hex(), fields=fields, delta=diff)


def unwind(t, row, meta):
    f = row["frame"]
    a, p, h, l = (f[k] for k in ("start", "fde", "cie", "lsda"))
    raw, _, cie, fde, table = meta[row["symbol"]]
    assert raw.hex() == row["raw"]
    common, linked = bytearray(cie), bytearray(fde)
    struct.pack_into("<i", common, 19, 0x64efa28-h-19)
    struct.pack_into("<Ii", linked, 4, p+4-h, a-p-8)
    struct.pack_into("<i", linked, 17, l-p-17)
    for va, rec in [(p, linked), (h, common)]:
        assert check.u32(rec, 0)+4 == len(rec)
        assert rec == t.read(va, len(rec), ".eh_frame")
    assert table == t.read(l, len(table), ".gcc_except_table")
    row.update(cie=cie.hex(), linked_cie=common.hex(), fde=fde.hex(), linked_fde=linked.hex(),
               lsda=table.hex())
    print("FDE", len(fde), "LSDA", len(table))


def compare(t):
    c.FLAGS[4] = "-Ccodegen-units=2"
    meta, objs = c.build()
    key, = [k for k in meta if "Ahj14" in k and "10dying_next" in k]
    cursor = placed(t, objs, key, NEXT, c.DEST)
    unwind(t, cursor, meta)
    c.FLAGS[4] = "-Ccodegen-units=16"
    meta, objs = c.build()
    rows = {}
    secondary = [(0x5a11970, 0x4dc6530, 0x5b8cfe0, 0x5b19760),
                 (0x5a11b80, 0x4dca730, 0x5b731c0, 0x5b18900)]
    for take, prune, collect, cleanup in PATHS + secondary:
        live = take in (0x5a10560, 0x5a10250)
        tag, drop = ("4Live", DROP) if live else ("3Alt", 0x5254840)
        edges = [t.edge(take, 0x2b8 if live else 0x21, prune),
                 t.edge(prune, 0x15b if live else 0xaa, collect),
                 t.edge(prune, 0x172 if live else 0xc1, 0x524ed60 if live else 0x524a900),
                 t.edge(collect, 0x126, NEXT)]
        if live:
            branch = t.read(prune+0x41, 52)
            assert branch.hex().startswith("498b46184d392e0f94c14883f8200f92c220ca80fa010f857e010000")
        else:
            branch = t.read(prune+0x1d, 34)
            assert branch.hex() == "4c8b2e488b46184c89e948f7d90f90c14883f8200f92c220ca80fa010f859a000000"
        dest = [0x64df498, 0x64df480, NEXT, drop, 0x5963a10, drop, 0x64df4c0,
                drop, cleanup, 0x64df4c0, drop, 0x63f0a50, 0x64df4c0]
        name, = [k for k,v in meta.items() if len(v[0]) == 610 and tag in k and "Ahj14" in k]
        row = placed(t, objs, name, collect, dest)
        sym = row["fields"][2][3]
        assert tag + "EE10dying_next" in sym
        alias = sym.replace("4Live", "3Alt")
        obj, body, _ = c.cursor_object(objs, alias)
        tab = obj.get_section_by_name(".symtab")
        one, = tab.get_symbol_by_name(alias)
        two, = tab.get_symbol_by_name(alias.replace("3Alt", "4Live"))
        assert one["st_shndx"] == two["st_shndx"] and two["st_value"] == 0
        assert len(body) == two["st_size"] == 958
        row.update(edges=edges, prune_frame=t.frames[prune], guard=branch.hex(),
                   excluded_cursor=body.hex(), alias=alias)
        unwind(t, row, meta)
        rows[hex(collect)] = row
    return dict(target=r.SHA, flags=c.FLAGS.copy(), cursor=cursor, collectors=rows)


def run(compare, here):
    if not __debug__:
        raise SystemExit("assertions required")
    print(r.SHA, sys.version.split()[0], r.capstone.__version__, r.elftools.__version__)
    print(subprocess.check_output(c.FLAGS[:2]+["--version"], text=True).strip())
    t = Target()
    first = compare(t)
    assert first == compare(t)
    output = json.dumps(first, indent=2, sort_keys=True) + "\n"
    path = here / "comparison.json"
    if sys.argv[1:] == ["--write"]:
        path.write_text(output)
    assert path.read_text() == output
    print("two builds agree, byte and destination controls passed")


if __name__ == "__main__":
    run(compare, HERE)
