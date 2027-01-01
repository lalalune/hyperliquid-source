"""Compare unlinked numeric readers, their compiler jump tables and visitor calls."""
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path[:0] = ["tools", "research/work-items/RE-002-clap-width-013"]
from byte_progress import compare, digest
from compare import relocations
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGETS = {0x1745250: 4, 0x341a710: 21, 0x3471dc0: 19, 0x347f020: 59, 0x349ca30: 22}


LAYOUTS = {0x33ec3f0: 42, 0x3406ed0: 34, 0x343fe30: 52, 0x34889f0: 62}
WITNESSES = {0x347c060: 42, 0x34342e0: 34, 0x3455880: 34, 0x346dd00: 34}


def data_section(elf, label):
    sec = elf.get_section_by_name(label)
    if sec is None:
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(label)
        sec = elf.get_section(sym["st_shndx"])
        assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
    return sec


def extract(elf, sym):
    sec = elf.get_section(sym["st_shndx"])
    assert sym["st_info"]["type"] == "STT_FUNC" and sec["sh_flags"] & 4
    assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
    return sec.data(), list(relocations(elf, sec.name)) if elf.get_section_by_name(".rela"+sec.name) else []


def objects(path, layout):
    readers, helpers = {}, {}
    for obj in sorted(path.glob("x86_64-unknown-linux-gnu/release/deps/*anyinner_lib*.rcgu.o.rcgu.o")):
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            fde = {}
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if not sym["st_size"]:
                    continue
                if sym.name.startswith("_ZN10serde_core2de7Visitor") and "visit_" in sym.name:
                    helpers[sym.name] = extract(elf, sym)
                if not sym.name.startswith("_ZN9rmp_serde6decode7any_num17h") or sym["st_size"] != (707 if layout else 705):
                    continue
                body, rels = extract(elf, sym)
                if layout:
                    if body[481:483] != b"\xc6\x47":
                        continue
                elif body[96:98] != b"\x80\xf9":
                    continue
                assert len(rels) == (16 if layout else 11) and all(r["addend"] == -4 for r in rels)
                assert [r["offset"] for r in rels if r["kind"] == 2] == ([24, 473] if layout else [20, 557])
                jt = data_section(elf, rels[0]["symbol"])
                entries = list(relocations(elf, jt.name))
                assert len(entries) == 33 and jt.data() == bytes(132)
                for j, r in enumerate(entries):
                    assert r["kind"] == 2 and r["offset"] == 4*j and r["symbol"] == ".text." + sym.name
                jumps = [r["addend"] - r["offset"] for r in entries]
                err = data_section(elf, rels[8 if layout else 6]["symbol"])
                ref, = relocations(elf, err.name)
                assert (ref["offset"], ref["kind"], ref["addend"]) == (0, 1, 0)
                msg = data_section(elf, ref["symbol"]).data()
                if not fde:
                    fde = {r["symbol"]: r["offset"] for r in relocations(elf, ".eh_frame")}
                pos = fde[".text." + sym.name]
                eh = elf.get_section_by_name(".eh_frame").data()
                assert struct.unpack_from("<I", eh, pos+4)[0] == len(body) and eh[pos+8] == 0
                cfi = eh[pos+9:pos-4+struct.unpack_from("<I", eh, pos-8)[0]]
                readers[sym.name] = (body, rels, jumps, err.data(), msg, cfi)
    assert readers and helpers
    return readers, helpers


def main():
    b = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert digest(b) == SHA
    secs = {s["name"]: s for s in sections(b)}

    def read(section, va, size):
        s = secs[section]
        offset = va - s["address"]
        assert 0 <= offset <= s["size"] - size
        p = s["offset"] + offset
        return b[p:p+size]

    rd = secs[".rela.dyn"]
    slots = {a: v for a, k, v in struct.iter_unpack("<QQq", read(".rela.dyn", rd["address"], rd["size"]))
             if k == 8}
    frames = {f["start"]: f for f in eh_frame_records(b)[1]}
    sets = {}
    for mode in ("small", "keys", "layout"):
        first, second = [objects(Path(f"work/l{i}" if mode == "layout" else f"work/key-{mode}-{i}"), mode == "layout") for i in "ab"]
        assert first == second
        sets[mode] = first
    code, rows, callees, twins = bytearray(), [], {}, []
    for a, count in (TARGETS | LAYOUTS | WITNESSES).items():
        layout = a not in TARGETS
        size = 707 if layout else 705
        index, step = (483, 2) if layout else (98, 1)
        old = Path("research/work-items/RE-002-i3929-harness-same-extent-" + ("census" if layout else "wave3"))
        previous = (old / "bodies.bin").read_bytes()
        prior = {r["start"]: r for r in json.loads((old / "census.json").read_bytes())["records"]}
        frame = frames[a]
        assert frame["end"] == a+size and frame["lsda"] is None
        target = read(".text", a, size)
        prior_row = prior[a]
        off = prior_row["source_offset"]
        negative = compare(previous[off:off+size], target, prior_row["relocations"])
        assert not negative["relocation_qualified"]
        assert prior_row["target_body_sha256"] == digest(target)
        mode = "layout" if layout else "small" if count == 4 else "keys"
        readers, helpers = sets[mode]
        matches, controls = [], []
        for name, data in readers.items():
            body, rels = data[:2]
            result = compare(body, target, rels)
            if result["relocation_qualified"]:
                matches.append((name, data, result))
            elif abs(body[index]-count) == step:
                controls.append(dict(symbol=name, limit=body[index], source_sha256=digest(body),
                                     differences=result["non_relocation_difference_offsets"]))
        (name, (body, rels, jumps, err, msg, cfi), score), = matches
        assert body[index] == count and {c["limit"] for c in controls} == {count-step, count+step}
        if layout:
            assert all(c["differences"] == [483, 555] for c in controls)
        crossed = []
        if not layout:
            other = "keys" if mode == "small" else "small"
            for symbol, (alt, fixes, *_) in sets[other][0].items():
                if alt[98] != count:
                    continue
                offsets = compare(alt, target, fixes)["non_relocation_difference_offsets"]
                assert offsets == [617, 618, 619, 620, 621, 623, 624]
                crossed.append(dict(build=other, symbol=symbol, sha256=digest(alt), differences=offsets))
            assert crossed
        for wrong in (read(".text", a+1, size), bytes([target[0]^1])+target[1:]):
            assert not compare(body, wrong, rels)["relocation_qualified"]
        eh_size = int.from_bytes(read(".eh_frame", frame["fde"], 4), "little")
        eh = read(".eh_frame", frame["fde"], eh_size+4)
        assert eh[16] == 0 and eh[17:].rstrip(b"\0") == cfi.rstrip(b"\0")
        rels = [dict(r) for r in rels]
        for r in rels:
            i = r["offset"]
            dest = a+i+4+struct.unpack_from("<i", target, i)[0]
            r["destination"] = hex(dest)
            if i in (20, 24):
                observed = struct.unpack("<33i", read(".rodata", dest, 132))
                assert [dest+delta-a for delta in observed] == jumps and all(0 <= j < size for j in jumps)
            elif i in (557, 473):
                assert len(err) == 24 and read(".data.rel.ro", dest, 24) == err
                assert read(".rodata", slots[dest], len(msg)) == msg == b"failed to fill whole buffer"
                r["relative"] = hex(slots[dest])
            else:
                assert r["kind"] == 4 and target[i-1] == 0xe8
                helper, fixups = helpers[r["symbol"]]
                assert frames[dest]["end"] == dest+len(helper)
                actual = read(".text", dest, len(helper))
                check = compare(helper, actual, fixups)
                assert check["relocation_qualified"], (hex(dest), check)
                witness = dict(start=dest, symbol=r["symbol"], source_sha256=digest(helper),
                               target_sha256=digest(actual), relocations=fixups, **check)
                assert callees.setdefault(dest, witness) == witness
        if a in WITNESSES:
            twin, = [row for row in rows if row["source_body_sha256"] == digest(body)]
            assert twin["symbol"] == name and twin["relocations"] != rels
            twins.append(dict(start=a, end=frame["end"], target_body_sha256=digest(target),
                              shared_with=twin["start"], relocations=rels, **score))
            continue
        print(hex(a), mode, count, "prior fixed diffs", negative["non_relocation_difference_offsets"],
              "raw", score["raw_equal_bytes"], "fixed", score["non_relocation_bytes"], "fields", len(rels))
        rows.append(dict(start=a, end=frame["end"], parameter=count, build=mode, symbol=name,
                         source_offset=len(code), source_body_sha256=digest(body), target_body_sha256=digest(target),
                         frame=frame, object_cfi=cfi.hex(), target_cfi=eh[17:].hex(), relocations=rels,
                         jump_offsets=jumps, error_data=err.hex(), literal=msg.decode(), prior=negative,
                         adjacent_controls=controls, context_controls=crossed, **score))
        code.extend(body)
    print("readers", len(rows), "distinct visitors", len(callees))
    print({k: sum(w[k] for w in rows) for k in ("bytes", "raw_equal_bytes", "non_relocation_bytes")})
    assert len(twins) == 4 and len(callees) == 136 and len({w["source_body_sha256"] for w in rows}) == 9
    doc = dict(target_sha256=SHA, records=rows, uncredited=twins, visitors=list(callees.values()))
    for path, data in ((HERE/"bodies.bin", code), (HERE/"records.json", (json.dumps(doc, indent=1, sort_keys=True)+"\n").encode())):
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(data)
        else:
            assert not sys.argv[1:] and path.read_bytes() == data


if __name__ == "__main__":
    main()
