"""RE-006 #3915. Compare TWAP removal exception records from Rust objects."""
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import replay as ring

HERE = Path(__file__).resolve().parent
u32 = lambda b, i: struct.unpack_from("<I", b, i)[0]


def objects(directory):
    result = {}
    for path in directory.glob("*.rcgu.o"):
        elf = ring.ELFFile(io.BytesIO(path.read_bytes()))
        rel = elf.get_section_by_name(".rela.eh_frame")
        if not rel:
            continue
        table = elf.get_section(rel["sh_link"])
        eh = elf.get_section(rel["sh_info"]).data()
        refs = {r["r_offset"]: table.get_symbol(r["r_info_sym"])
                for r in rel.iter_relocations()
                if r["r_info_type"] == 2 and r["r_addend"] == 0}
        for pc, sym in refs.items():
            if pc + 9 not in refs or sym["st_value"]:
                continue
            sec = elf.get_section(sym["st_shndx"])
            if not sec.name.startswith(".text."):
                continue
            name = sec.name[6:]
            if not any(x in name for x in ("6remove", "9from_iter", "10dying_next")):
                continue
            ls = refs[pc + 9]
            exc = elf.get_section(ls["st_shndx"])
            assert exc.name.startswith(".gcc_except_table.") and not ls["st_value"]
            assert not elf.get_section_by_name(".rela" + exc.name)
            start = pc - 8
            cie = pc - 4 - u32(eh, pc - 4)
            assert refs[cie + 19].name == "DW.ref.rust_eh_personality"
            assert u32(eh, cie) == 28 and u32(eh, pc + 4) == sec.data_size
            calls = elf.get_section_by_name(".rela" + sec.name)
            edges = [(r["r_offset"], table.get_symbol(r["r_info_sym"]).name)
                     for r in calls.iter_relocations() if r["r_info_type"] == 4 and r["r_addend"] == -4]
            result[name] = (sec.data(), edges, eh[cie:cie+32],
                            eh[start:start+4+u32(eh, start)], exc.data())
    return result


def build():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        for src in (ring.SOURCE, ring.MAP):
            shutil.copyfile(src, Path(tmp) / src.name)
        subprocess.run(ring.FLAGS + ["secondary.rs"], cwd=tmp, check=True)
        return objects(Path(tmp))


def compare(objs):
    data = Path("artifacts/node/115/hl-node").read_bytes()
    assert ring.digest(data) == ring.SHA
    elf = ring.ELFFile(io.BytesIO(data))
    frames = {r["start"]: r for r in ring.fde_extents.eh_frame_records(data)[1]}
    prior = json.loads((ring.HERE / "comparison.json").read_text(encoding="utf-8"))
    assert prior["target"] == ring.SHA

    def read(section, va, size):
        sec = elf.get_section_by_name(section)
        i = va - sec["sh_addr"]
        assert 0 <= i < i+size <= sec["sh_size"]
        i += sec["sh_offset"]
        return data[i:i+size]

    def eh(va):
        return read(".eh_frame", va, 4 + u32(read(".eh_frame", va, 4), 0))

    slot = 0x64efa28
    reloc, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
              if r["r_offset"] == slot]
    assert reloc["r_info_type"] == 8 and reloc["r_addend"] == 0x5cad7b0 in frames
    records = {}
    for _, root, _, _, _, collect, cursor in ring.ROWS:
        base = prior["bodies"][hex(root)]
        name = base["symbol"]
        assert objs[name][0].hex() == base["raw"]
        roles = dict(zip((root, collect, cursor), (name, objs[name][1][3][1], objs[name][1][4][1])))
        for a, sym in roles.items():
            if hex(a) in records:
                assert records[hex(a)]["symbol"] == sym
                continue
            raw, calls, cie, frame, lsda = objs[sym]
            f = frames[a]
            code = read(".text", a, f["end"]-a)
            assert len(code) == len(raw)
            if a == root:
                assert code.hex() == base["target"]
            edges = []
            for i, label in calls:
                if label not in roles.values() and label != "_Unwind_Resume":
                    continue
                dst = 0x63f0a50 if label == "_Unwind_Resume" else next(k for k,v in roles.items() if v == label)
                assert raw[i-1:i+4] == b"\xe8" + bytes(4)
                assert code[i-1:i+4] == b"\xe8" + struct.pack("<i", dst-a-i-4)
                edges.append([hex(a+i-1), code[i-1:i+4].hex(), hex(dst)])
            assert len(edges) == (3 if a == root else 7 if a == collect else 0)
            c, p, l = f["cie"], f["fde"], f["lsda"]
            linked_cie = bytearray(cie)
            struct.pack_into("<i", linked_cie, 19, slot-c-19)
            assert linked_cie == eh(c)
            linked = bytearray(frame)
            assert linked[8:12] == linked[17:21] == bytes(4)
            struct.pack_into("<Ii", linked, 4, p+4-c, a-p-8)
            struct.pack_into("<i", linked, 17, l-p-17)
            target = eh(p)
            table = read(".gcc_except_table", l, len(lsda))
            def diff(x, y):
                return [i for i in range(max(len(x), len(y))) if x[i:i+1] != y[i:i+1]]
            df, dl = diff(linked, target), diff(lsda, table)
            source_sites = sites(lsda, raw)
            target_sites = sites(table, code)
            assert dl == ([6] if a == collect else [])
            assert df == ([55,56] if a == cursor else [0,84,85,86,87] if a == root and len(code)==907 else [])
            if a == cursor:
                # DW_CFA_advance_loc2 follows the last save at body offset 11.
                assert frame[54] == target[54] == 3
                epilogues = []
                for body, record in ((raw, frame), (code, target)):
                    loc = 11 + struct.unpack_from("<H", record, 55)[0]
                    assert body[loc:loc+11].hex() == "5b415c415d415e415f5dc3"
                    epilogues.append(loc)
                print("first pop offsets", epilogues)
            if a == collect:
                assert source_sites[0][1] == 9 and target_sites[0][1] == 6
                assert source_sites[0][4] == [target_sites[0][0]+3] and target_sites[0][4] == [target_sites[0][0]]
                assert source_sites[1:] == target_sites[1:]
            else:
                assert [r[:4] for r in source_sites] == [r[:4] for r in target_sites]
            for x,y in [(linked_cie,eh(c)), (linked,target), (lsda,table)]:
                if x != y:
                    continue
                for j in range(len(x)):
                    bad = bytearray(x)
                    bad[j] ^= 1
                    assert bad != y
            broken = bytearray(table)
            broken[12 if a != collect else 7] ^= 1
            try:
                assert sites(broken,code) == target_sites
            except AssertionError:
                pass
            else:
                raise AssertionError("changed pad accepted")
            print(hex(a), "FDE", len(frame), len(target), df, "LSDA", len(lsda), dl, "calls", len(edges))
            records[hex(a)] = dict(symbol=sym, source_sites=source_sites, target_sites=target_sites, frame=f, calls=edges,
                cie=cie.hex(), placed_cie=linked_cie.hex(), source=frame.hex(),
                placed=linked.hex(), target=target.hex(), fde_delta=df,
                source_table=lsda.hex(), target_table=table.hex(), table_delta=dl,
                text_hashes=[ring.digest(x) for x in (raw, code)])
    return dict(target=ring.SHA, personality=[slot, reloc["r_addend"]], records=records)


def sites(table, body):
    it = iter(table)
    def number():
        n = 0
        for shift in range(0, 35, 7):
            b = next(it)
            n |= (b & 127) << shift
            if b < 128:
                return n
        raise ValueError("invalid ULEB")
    assert next(it) == 255
    enc = next(it)
    assert enc in (155, 255)
    if enc == 155:
        assert number() == 57
    assert next(it) == 1
    size = number()
    it = iter(bytes(next(it) for _ in range(size)))
    cs = ring.capstone.Cs(ring.capstone.CS_ARCH_X86, ring.capstone.CS_MODE_64)
    instructions = {i: (n, op) for i,n,op,_ in cs.disasm_lite(body, 0)}
    assert sum(n for n,_ in instructions.values()) == len(body)
    rows = []
    while it.__length_hint__():
        i, n, pad, action = (number() for _ in range(4))
        assert i in instructions and (i+n in instructions or i+n == len(body))
        assert pad in instructions
        calls = [p for p, (_,op) in instructions.items() if i <= p < i+n and op == "call"]
        rows.append([i, n, pad, action, calls])
    return rows


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    assert ring.digest(ring.SOURCE.read_bytes()) == "b0ce42b379d3356566fc15cd98abcc8045ee927fcfa463355914c87cd31269f3"
    assert ring.digest(ring.MAP.read_bytes()) == "86c2eda5574898a23ebc4047c45fa02caeac51707c837ffedbcc4205dc2869a0"
    print(ring.SHA, sys.version.split()[0], ring.capstone.__version__, ring.elftools.__version__)
    print(subprocess.check_output(ring.FLAGS[:2]+["--version"], text=True).strip())
    one = build()
    assert one == build()
    result = compare(one)
    output = json.dumps(result, indent=2) + "\n"
    path = HERE / "records.json"
    if sys.argv[1:] == ["--write"]:
        path.write_text(output, encoding="utf-8")
    assert output == path.read_text(encoding="utf-8")
    print("two builds agree, byte and landing pad controls passed")
