"""RE-006 #3915, compare TWAP tree consumption with two codegen units."""
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import compare as thin
from compare import check, r

HERE = Path(__file__).resolve().parent
FLAGS = thin.FLAGS.copy()
FLAGS[4] = "-Ccodegen-units=2"
VAs = (0x51e11e0, 0x51e78c0)
DEST = [0x64df4a0]*4 + [0x64a36e8, 0x64df830, 0x64a37a8, 0x64df830]


def build():
    assert r.digest(r.SOURCE.read_bytes()) == "b0ce42b379d3356566fc15cd98abcc8045ee927fcfa463355914c87cd31269f3"
    assert r.digest(r.MAP.read_bytes()) == "86c2eda5574898a23ebc4047c45fa02caeac51707c837ffedbcc4205dc2869a0"
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        d = Path(tmp)
        shutil.copyfile(r.MAP, d / "mymap.rs")
        (d / "secondary.rs").write_bytes(r.SOURCE.read_bytes() +
            b"\nfn main(){std::hint::black_box(take);}\n")
        subprocess.run(FLAGS, cwd=d, check=True)
        return check.objects(d), {p.name: p.read_bytes() for p in d.glob("secondary.secondary.*.rcgu.o")}


def cursor_object(objects, name):
    for blob in objects.values():
        elf = r.ELFFile(io.BytesIO(blob))
        rel = elf.get_section_by_name(".rela.text." + name)
        if rel:
            sec = elf.get_section(rel["sh_info"])
            tab = elf.get_section(rel["sh_link"])
            sym, = tab.get_symbol_by_name(name)
            assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
            assert elf.get_section(sym["st_shndx"]).name == sec.name == ".text." + name
            return elf, sec.data(), [(x, tab.get_symbol(x["r_info_sym"])) for x in rel.iter_relocations()]
    raise ValueError(name)


def compare(build_result):
    meta, objects = build_result
    data = Path("artifacts/node/115/hl-node").read_bytes()
    assert r.digest(data) == r.SHA
    elf = r.ELFFile(io.BytesIO(data))
    frames = {f["start"]: f for f in r.fde_extents.eh_frame_records(data)[1]}
    def read(section, va, n):
        s = elf.get_section_by_name(section)
        i = va - s["sh_addr"]
        assert 0 <= i < i+n <= s["sh_size"]
        i += s["sh_offset"]
        return data[i:i+n]

    old = json.loads((thin.HERE / "comparison.json").read_text())
    assert old["target"] == r.SHA and old["flags"] == thin.FLAGS
    records = {}
    for a in VAs:
        prior = old["excluded"][hex(a)]
        prefix = prior["symbol"].split(".llvm.")[0]
        name, = [k for k in meta if k.split(".llvm.")[0] == prefix]
        raw, _, cie, fde, table = meta[name]
        obj, body, rels = cursor_object(objects, name)
        f = frames[a]
        code = read(".text", a, f["end"]-a)
        assert raw == body and len(raw) == len(code) == 938 and code.hex() == prior["target"]
        fields = []
        placed = bytearray(raw)
        for (x, sym), dest in zip(rels, DEST, strict=True):
            off, kind = x["r_offset"], x["r_info_type"]
            assert x["r_addend"] == -4 and raw[off:off+4] == bytes(4)
            label = sym.name
            if kind == 2:
                label = obj.get_section(sym["st_shndx"]).name
                assert label.startswith(".data.rel.ro.") and not sym["st_value"]
            else:
                assert kind == 9 and (label == "_rjem_sdallocx" if dest == DEST[0]
                                      else label.endswith("13unwrap_failed"))
            fields.append([off, kind, -4, label, dest])
            struct.pack_into("<i", placed, off, dest-4-a-off)
        assert placed == code
        for i in range(len(code)):
            bad = placed.copy()
            bad[i] ^= 1
            assert bad != code
        for off, *_, dest in fields:
            bad = placed.copy()
            struct.pack_into("<i", bad, off, dest+8-4-a-off)
            assert bad != code
        c, p, l = f["cie"], f["fde"], f["lsda"]
        linked = bytearray(fde)
        common = bytearray(cie)
        struct.pack_into("<i", common, 19, 0x64efa28-c-19)
        struct.pack_into("<Ii", linked, 4, p+4-c, a-p-8)
        struct.pack_into("<i", linked, 17, l-p-17)
        for va, record in [(p, linked), (c, common)]:
            assert check.u32(record, 0)+4 == len(record)
            assert read(".eh_frame", va, len(record)) == record
        assert table == read(".gcc_except_table", l, len(table))
        assert check.sites(table, raw) == check.sites(table, code)
        pop = 11 + struct.unpack_from("<H", fde, 55)[0]
        assert code[pop:pop+11].hex() == "5b415c415d415e415f5dc3"
        diff = [i for i,(x,y) in enumerate(zip(raw, code)) if x != y]
        print(hex(a), "prior non-field", prior["non_field_count"], "raw", len(raw)-len(diff),
              "placed", len(code), "first pop", pop, "FDE", len(fde), "LSDA", len(table))
        records[hex(a)] = dict(symbol=name, frame=f, fields=fields, raw=raw.hex(), target=code.hex(),
            raw_delta=diff, cie=cie.hex(), linked_cie=common.hex(), fde=fde.hex(),
            linked_fde=linked.hex(), lsda=table.hex(), sites=check.sites(table, code))
    return dict(target=r.SHA, flags=FLAGS, records=records)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    print(r.SHA, sys.version.split()[0], r.capstone.__version__, r.elftools.__version__)
    print(subprocess.check_output(FLAGS[:2]+["--version"], text=True).strip())
    first = compare(build())
    assert first == compare(build())
    output = json.dumps(first, indent=2) + "\n"
    path = HERE / "cursor.json"
    if sys.argv[1:] == ["--write"]:
        path.write_text(output)
    assert path.read_text() == output
    print("two builds agree, byte and destination controls passed")
