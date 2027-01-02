"""RE-001 #3929. SideMap token pair MessagePack FDE in the unassigned S3 residual."""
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
ROOT, LOC = 0x52f7640, 0x915f84
FREE, UNWIND = 0x64df4a0, 0x63f0a50
GOT = {FREE: ("_rjem_sdallocx", 0x635de30)}
CALL = {0x531f560: "17serialize_element", 0x5324f50: "SerializeTuple$GT$3end",
        0x5963650: "finish_grow", 0x5963a10: "do_reserve_and_handle"}
DESTS = {ROOT: [0x531f560, 0x531f560, 0x5324f50, FREE, LOC, 0x5963650, 0x5963a10, FREE, UNWIND]}
PATHS = {ROOT: [(0x5a27f30, 0x5a27fdd, ROOT), (0x5a27f30, 0x5a27fbb, 0x57cf860),
                (0x531f560, 0x531f635, 0x57d00b0)]}


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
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
        directory = "token-pair"
        defs = {}
        for path in (out / directory).glob("pair.pair.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and sym.name:
                    defs[sym.name] = (path, obj, sym)
        fde = fdes[a]
        n = fde["end"]-a
        if not (fde["section"] == ".text" and fde["lsda"] == 0x3a24f4):
            raise AssertionError()
        if not (ledger[a] == fde["end"] == 0x52f7839):
            raise AssertionError()
        def insns_at(base):
            return {i.address: i for i in prior.insns(read(base, fdes[base]["end"]-base), base)}
        row = insns_at(ROOT)
        if not (fde["fde"] == 0x13416e0):
            raise AssertionError()
        caller = insns_at(0x5a27f30)
        for site, addr, text in [(0x5a27fac, 0x93a900, b"tokens"), (0x5a27fc6, 0x91b3d1, b"SideMap")]:
            if not (caller[site].mnemonic == "lea" and prior.target(caller[site]) == addr):
                raise AssertionError()
            if not (read(addr, len(text)) == text):
                raise AssertionError()
        if not (caller[0x5a27fb3].op_str == "edx, 6" and caller[0x5a27fd2].op_str == "ecx, 7"):
            raise AssertionError()
        if not (row[0x52f765e].op_str == "rcx, 0xa"):
            raise AssertionError()
        if not (row[0x52f7664].bytes[-8:] + row[0x52f7675].bytes[-4:-2] == b"_ExtStruct"):
            raise AssertionError()
        if not (row[0x52f767f].op_str == "0x52f774e"):
            raise AssertionError()
        if not (row[0x52f7685].op_str == "byte ptr [rsi + 0xc], 2"):
            raise AssertionError()
        if not (row[0x52f76af].op_str == "byte ptr [rcx + rax], 0x92"):
            raise AssertionError()
        if not (row[0x52f76de].op_str == "rdx, qword ptr [r14]"):
            raise AssertionError()
        if not (row[0x52f76fb].op_str == "rdx, qword ptr [r14 + 8]"):
            raise AssertionError()
        plt = elf.get_section_by_name(".rela.plt")
        names = elf.get_section(plt["sh_link"])
        slot = prior.target(prior.insns(read(UNWIND, 6), UNWIND)[0])
        if not ([names.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
                if r["r_offset"] == slot] == ["_Unwind_Resume"]):
            raise AssertionError()
        tag = "rmp-serde serialize_newtype_struct"
        key = "serde_core..ser..Serializer$GT$24serialize_newtype_struct"
        name, = [s for s in defs if key in s and defs[s][2]["st_size"] == n]
        path, obj, sym = defs[name]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if not (sym["st_value"] == 0 and len(raw) == sym["st_size"] == n):
            raise AssertionError((name, len(raw), n))
        table = obj.get_section_by_name(".gcc_except_table."+name).data()
        if not (len(table) == 16 and not obj.get_section_by_name(".rela.gcc_except_table."+name)):
            raise AssertionError()
        lsda = read(fde["lsda"], len(table))
        rel = obj.get_section_by_name(".rela"+sec.name)
        fields = []
        for r, dest in zip(rel.iter_relocations(), dests, strict=True):
            ref = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
            k, off = r["r_info_type"], r["r_offset"]
            if not (r["r_addend"] == -4 and raw[off:off+4] == bytes(4)):
                raise AssertionError()
            field = dict(offset=off, width=4, kind=k, addend=-4, destination=dest, symbol=ref.name)
            if dest in CALL:
                if not ref.name:
                    field["symbol"] = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                if not (k == 4 and CALL[dest] in field["symbol"] and dest in fdes):
                    raise AssertionError()
                if not (bound.setdefault(dest, field["symbol"]) == field["symbol"]):
                    raise AssertionError()
            elif dest == LOC:
                if not (k == 2):
                    raise AssertionError()
                _, owner, text_sym = defs[ref.name]
                literal = owner.get_section(text_sym["st_shndx"]).data()
                if not (text_sym["st_value"] == 0 and literal == read(dest, 21) == b"expected i8 and bytes"):
                    raise AssertionError()
                field["literal"] = literal.decode()
            elif dest in GOT:
                role, target = GOT[dest]
                if not (k == 9 and role in ref.name and links[dest] == target and target in fdes):
                    raise AssertionError()
                field["resolved"] = links[dest]
            else:
                if not (dest == UNWIND and k == 4 and ref.name == "_Unwind_Resume"):
                    raise AssertionError()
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
        if not (len(cfi) > 1 and local_frames and all(rows_ == cfi for _, rows_ in local_frames)):
            raise AssertionError()
        print(tag, len(cfi)-1, "equal CFI rows")
        for parent, site, target in PATHS[a]:
            ins, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == site]
            if not (ins.mnemonic == "call"):
                raise AssertionError()
            if not (prior.target(ins) == target):
                raise AssertionError()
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
                if not (str(e) in ("instruction", "destination", "extent", "exception table")):
                    raise AssertionError()
                rejected += 1
            else:
                raise AssertionError("accepted corruption")
        item.update(tag=tag, source_offset=len(blob), edges=PATHS[a], cfi=cfi)
        rows.append(item)
        blob += raw
        helpers[directory] = {}
        if not (len(set(bound.values())) == len(bound)):
            raise AssertionError()
        for dest, symbol in bound.items():
            _, obj, sym = defs[symbol]
            sec = obj.get_section(sym["st_shndx"])
            x, y = sec.data(), read(dest, fdes[dest]["end"]-dest)
            h = dict(role=CALL[dest], source_size=len(x), target_size=len(y),
                     source_sha256=sha(x), target_sha256=sha(y))
            if len(x) == len(y):
                fields = []
                for q in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
                    if not (q["r_info_type"] in (2, 4, 9)):
                        raise AssertionError()
                    fields.append(q["r_offset"])
                mask = {o+i for o in fields for i in range(4)}
                h.update(offsets=fields, differences=[i for i in range(len(x)) if i not in mask and x[i]!=y[i]])
            helpers[directory][hex(dest)] = h
            print(hex(dest), CALL[dest], len(x), len(y), len(h["differences"]) if "differences" in h else "extent")
    print(rejected, "mutations rejected, one FDE, no helper credit")
    return blob, dict(target_sha256=prior.SHA, records=rows, helpers=helpers)


def main():
    mode, out = sys.argv[1:]
    if not (mode in ("--record", "--register", "--check")):
        raise AssertionError()
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    if not (BIN.read_bytes() == raw and stable_names(DOC.read_bytes()) == stable_names(record)):
        raise AssertionError()
    record = DOC.read_bytes()
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    windows = []
    for i, row in enumerate(doc["records"]):
        a, end = row["start"], row["end"]
        shape = "SideMap tokens"
        w = dict(id=f"node115-token-side-map-{a:x}", component="foundation", dependency="vendored-crates", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} MessagePack {shape} pair probe ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO rmp-serde serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, decoded tokens caller and SideMap literal, decoded CFI and raw LSDA, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-01.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
