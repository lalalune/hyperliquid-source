"""RE-001 #3929. Borrowed pair and SideMap MessagePack FDEs in the unassigned S3 residual."""
import csv
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(Path("research/work-items") / "RE-001-node115-genesis-account-cleanup"))
sys.path.insert(0, "research/work-items/RE-001-node115-runtime-config-rmp")
from replay import frames, stable_names
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
ROOT, RES = 0x5310290, 0x5963a10
HEX, FREE, UNWIND = 0x64e4d08, 0x64df4a0, 0x63f0a50
GOT = {HEX: ("to_hex_raw", 0x2eabb50), FREE: ("_rjem_sdallocx", 0x635de30)}
CALL = {RES: "do_reserve_and_handle", 0x57cee80: "write_array_len",
        0x57cf5d0: "write_str", 0x5321780: "17serialize_element", 0x5325140: "3end"}
DESTS = {ROOT: [0x57cee80, HEX, 0x57cf5d0, 0x5321780, 0x5325140, FREE, RES, FREE, UNWIND]}
PATHS = {ROOT: [(0x52a7fc0, 0x52a865b, 0x513f950),
                (0x52a7fc0, 0x52a8680, ROOT), (0x52a7fc0, 0x52a86ad, ROOT),
                (0x52a7fc0, 0x52a883d, ROOT), (ROOT, 0x5310393, 0x5321780),
                (0x5321780, 0x5321866, 0x5307170)]}


SIDE, KEY = 0x531b8b0, 0x91b3d1
P19 = "research/work-items/RE-002-node115-p19-l1map-rmp-encoders/records.json"
CALL.update({0x5323e50: "17serialize_element", 0x57cfd20: "write_uint",
             0x52f4cc0: "24serialize_newtype_struct"})
DESTS[SIDE] = [0x5323e50, 0x57cee80, 0x57cfd20, FREE, KEY, 0x52f4cc0,
               0x5325140, FREE, RES, FREE, UNWIND]
PATHS[SIDE] = [(0x52aa060, 0x52aa2be, SIDE), (0x52c85f0, 0x52c876b, SIDE),
               (0x52c85f0, 0x52c8805, SIDE), (0x5323e50, 0x5323f28, 0x57cfd20),
               (0x52f4cc0, 0x52f4d80, 0x548e970), (0x52f4cc0, 0x52f4da0, 0x548e970),
               (0x548e970, 0x548ea25, 0x57cfd20), (0x548e970, 0x548ea7c, 0x57cfd20)]


def run(out):
    image = prior.NODE.read_bytes()
    assert sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("Linux AMD64 node #115", prior.SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    dyn = elf.get_section_by_name(".rela.dyn")
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", dyn.data()) if k == 8}
    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    with (Path("research/work-items") / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(f, delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    targets = dict(frames(prior.NODE, {(a, fdes[a]["end"]) for a in PATHS}))
    rows, blob, helpers, rejected = [], b"", {}, 0
    for a, dests in DESTS.items():
        bound = {}
        directory = "address-time" if a == ROOT else "side-map"
        defs = {}
        for path in (out / directory).glob("pair.pair.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and sym.name:
                    defs[sym.name] = (path, obj, sym)
        fde = fdes[a]
        n = fde["end"]-a
        assert fde["section"] == ".text" and fde["lsda"] == (0x3a2a6c if a == ROOT else 0x3a32dc)
        assert ledger[a] == fde["end"] == (0x5310457 if a == ROOT else 0x531bb0b)
        def insns_at(base):
            return {i.address: i for i in prior.insns(read(base, fdes[base]["end"]-base), base)}
        row = insns_at(ROOT)
        for site, operands in [(0x5310315, "byte ptr [rax + rsi], 0x92"),
                               (0x531035b, "esi, 0x2a"), (0x5310360, "ecx, 0x14"),
                               (0x5310382, "r14, 0x14")]:
            assert row[site].op_str == operands
        assert insns_at(0x5307170)[0x53071e1].op_str == "esi, 0x54"
        side = insns_at(SIDE)
        assert prior.target(side[0x531b9dd]) == KEY and side[0x531b9e9].op_str == "ecx, 7"
        assert insns_at(0x5323e50)[0x5323f1f].op_str == "rdx, qword ptr [rdx]"
        assert insns_at(0x52f4cc0)[0x52f4d91].op_str == "r15, 0x10"
        amounts = insns_at(0x548e970)
        for site, key in [(0x548ea11, "b"), (0x548ea68, "s")]:
            assert amounts[site].mnemonic == "mov" and amounts[site].op_str.endswith(hex(ord(key)))
        plt = elf.get_section_by_name(".rela.plt")
        names = elf.get_section(plt["sh_link"])
        slot = prior.target(prior.insns(read(UNWIND, 6), UNWIND)[0])
        assert [names.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
                if r["r_offset"] == slot] == ["_Unwind_Resume"]
        tag = "serde_core Serialize for &T" if a == ROOT else "serde_core Serialize for (T0,T1)"
        selector = "$RF$T" if a == ROOT else "$LP$T0$C$T1$RP$"
        key = "serde_core..ser..Serialize$u20$for$u20$" + selector + "$GT$9serialize"
        name, = [s for s in defs if key in s and defs[s][2]["st_size"] == n]
        path, obj, sym = defs[name]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        assert sym["st_value"] == 0 and len(raw) == sym["st_size"] == n, (name, len(raw), n)
        table = obj.get_section_by_name(".gcc_except_table."+name).data()
        assert len(table) == (16 if a == ROOT else 28) and not obj.get_section_by_name(".rela.gcc_except_table."+name)
        lsda = read(fde["lsda"], len(table))
        rel = obj.get_section_by_name(".rela"+sec.name)
        fields = []
        for r, dest in zip(rel.iter_relocations(), dests, strict=True):
            ref = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
            k, off = r["r_info_type"], r["r_offset"]
            assert r["r_addend"] == -4 and raw[off:off+4] == bytes(4)
            field = dict(offset=off, width=4, kind=k, addend=-4, destination=dest, symbol=ref.name)
            if dest in CALL:
                if not ref.name:
                    field["symbol"] = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                assert k == 4 and CALL[dest] in field["symbol"] and dest in fdes
                assert bound.setdefault(dest, field["symbol"]) == field["symbol"]
            elif dest == KEY:
                assert k == 2
                _, data_obj, data_sym = defs[ref.name]
                data = data_obj.get_section(data_sym["st_shndx"])
                assert data_sym["st_size"] == 7
                pos = data_sym["st_value"]
                assert data.data()[pos:pos+7] == read(KEY, 7) == b"SideMap"
                field["literal"] = "SideMap"
            elif dest in GOT:
                role, target = GOT[dest]
                assert k == 9 and role in ref.name and links[dest] == target and target in fdes
                field["resolved"] = links[dest]
            else:
                assert dest == UNWIND and k == 4 and ref.name == "_Unwind_Resume"
                field["plt_slot"] = slot
            fields.append(field)
        native = read(a, n)
        metrics = check(a, raw, fields, table, native, lsda)
        print(hex(a), n, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"], "fixed")
        item = dict(start=a, end=a+n, fde=fde["fde"], lsda=fde["lsda"], lsda_hex=table.hex(),
                    symbol=name, relocations=fields,
                    source_body_sha256=sha(raw), target_body_sha256=sha(native), comparison=metrics)
        cfi = targets[a, a+n]
        local_frames = frames(path, {(0, n)})
        assert len(cfi) > 1 and local_frames and all(rows_ == cfi for _, rows_ in local_frames)
        print(tag, len(cfi)-1, "equal CFI rows")
        for parent, site, target in PATHS[a]:
            ins, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == site]
            assert ins.mnemonic == "call"
            assert prior.target(ins) == target
        for i in range(n+len(table)+1):
            bad, broken = bytearray(native), bytearray(lsda)
            if i == n+len(table):
                bad.pop()
            elif i >= n:
                broken[i-n] ^= 1
            else:
                bad[i] ^= 1
            try:
                check(a, raw, fields, table, bad, broken)
            except AssertionError as e:
                assert str(e) in ("instruction", "destination", "extent", "exception table")
                rejected += 1
            else:
                raise AssertionError("accepted corruption")
        item.update(tag=tag, source_offset=len(blob), edges=PATHS[a], cfi=cfi)
        rows.append(item)
        blob += raw
        helpers[directory] = {}
        assert len(set(bound.values())) == len(bound)
        for dest, symbol in bound.items():
            _, obj, sym = defs[symbol]
            sec = obj.get_section(sym["st_shndx"])
            x, y = sec.data(), read(dest, fdes[dest]["end"]-dest)
            h = dict(role=CALL[dest], source_size=len(x), target_size=len(y),
                     source_sha256=sha(x), target_sha256=sha(y))
            if len(x) == len(y):
                fields = []
                for q in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
                    assert q["r_info_type"] in (2, 4, 9)
                    fields.append(q["r_offset"])
                mask = {o+i for o in fields for i in range(4)}
                h.update(offsets=fields, differences=[i for i in range(len(x)) if i not in mask and x[i]!=y[i]])
            helpers[directory][hex(dest)] = h
            print(hex(dest), CALL[dest], len(x), len(y), len(h["differences"]) if "differences" in h else "extent")
    print(rejected, "mutations rejected, two FDEs, no helper credit")
    return blob, dict(target_sha256=prior.SHA, records=rows, helpers=helpers)


def main():
    mode, out = sys.argv[1:]
    assert mode in ("--record", "--register", "--check")
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    assert BIN.read_bytes() == raw and stable_names(DOC.read_bytes()) == stable_names(record)
    record = DOC.read_bytes()
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    windows = []
    for i, row in enumerate(doc["records"]):
        a, end = row["start"], row["end"]
        shape = "address/time" if a == ROOT else "u64/SideMap"
        w = dict(id=f"node115-borrowed-pair-rmp-{a:x}", component="foundation", dependency="vendored-crates", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} MessagePack {shape} pair probe ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO serde_core serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, three sequence writer calls, decoded CFI and raw LSDA, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if a == SIDE:  # main registers this extent from the p19 encoder packet; the comparison here is a replay only
            assert [v["evidence"] for v in hits] == [P19]
            continue
        assert hits == [w] or (mode == "--register" and not hits)
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-01.json", evidence=pins)
    else:
        assert pins.items() <= reg["evidence_sha256"].items()


if __name__ == "__main__":
    main()
