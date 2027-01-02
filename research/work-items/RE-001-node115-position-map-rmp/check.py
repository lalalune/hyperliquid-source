"""RE-001 #3929. Position map MessagePack FDE in the unassigned S3 residual."""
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
ROOT, RES, EQ = 0x517c850, 0x5963a10, 0x4e05fe0
DROP, PANIC, UNWIND = 0x4e4e610, 0x64df4c0, 0x63f0a50
CALL = {EQ: "PartialEq", RES: "do_reserve_and_handle", DROP: "drop_in_place",
        0x57cdfd0: "write_map_len", 0x57cee80: "write_array_len",
        0x52b7da0: "collect_seq", 0x57cfd20: "write_uint"}
DESTS = {ROOT: [EQ, 0x57cdfd0, 0x57cee80, EQ, 0x52b7da0, 0x57cfd20,
                RES, RES, RES, RES, DROP, PANIC, DROP, UNWIND, PANIC]}
PATHS = {ROOT: [(0x4d70b50, 0x4d70b99, EQ), (0x4d70b50, 0x4d70d05, EQ),
                (0x4d70b50, 0x4d70d68, ROOT), (0x4d70b50, 0x4d70fc2, 0x4d77290),
                (0x52b7da0, 0x52b7f1b, 0x5313140),
                (0x517cb90, 0x517cbc5, EQ), (0x517cb90, 0x517cc4a, EQ),
                (0x517cb90, 0x517cdf7, DROP), (0x517cb90, 0x517ce0a, DROP),
                (0x517ce20, 0x517ce53, EQ), (0x517ce20, 0x517cef2, EQ),
                (0x517ce20, 0x517d131, DROP), (0x517ce20, 0x517d146, DROP)]}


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
    defs = {}
    for path in (out / "fkeys").glob("replies.*.rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_size"] and sym.name:
                defs[sym.name] = (path, obj, sym)
    targets = dict(frames(prior.NODE, {(a, fdes[a]["end"]) for a in PATHS}))
    rows, blob, helpers, rejected = [], b"", {}, 0
    bound = {}
    for a, dests in DESTS.items():
        fde = fdes[a]
        n = fde["end"]-a
        if not (fde["section"] == ".text" and fde["lsda"] == 0x392914):
            raise AssertionError()
        if not (ledger[a] == fde["end"] == 0x517cb85):
            raise AssertionError()
        def insns_at(base):
            return {i.address: i for i in prior.insns(read(base, fdes[base]["end"]-base), base)}
        parent = insns_at(0x4d70b50)
        for site, key in [(0x4d70d52, "p"), (0x4d70fac, "S")]:
            if not (parent[site].mnemonic == "mov" and parent[site].op_str.endswith(hex(ord(key)))):
                raise AssertionError()
        if not (parent[0x4d70d62].op_str == "rsi, r12"):
            raise AssertionError()
        if not (insns_at(0x52b7da0)[0x52b7f79].op_str == "rcx, [rax + 0x48]"):
            raise AssertionError()
        plt = elf.get_section_by_name(".rela.plt")
        names = elf.get_section(plt["sh_link"])
        slot = prior.target(prior.insns(read(UNWIND, 6), UNWIND)[0])
        if not ([names.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
                if r["r_offset"] == slot] == ["_Unwind_Resume"]):
            raise AssertionError()
        tag = "PositionMap"
        name, = [s for s in defs if "replies.."+tag+"$GT$9serialize" in s and defs[s][2]["st_size"] == n]
        path, obj, sym = defs[name]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if not (sym["st_value"] == 0 and len(raw) == sym["st_size"] == n):
            raise AssertionError((name, len(raw), n))
        table = obj.get_section_by_name(".gcc_except_table."+name).data()
        if not (len(table) == 52 and not obj.get_section_by_name(".rela.gcc_except_table."+name)):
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
            elif dest == PANIC:
                if not (k == 9 and "panic_in_cleanup" in ref.name and links[dest] == 0x1680cab):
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
        helpers[hex(dest)] = h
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
        w = dict(id=f"node115-position-map-rmp-{a:x}", component="risk", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} p/n record MessagePack Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO risk serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, perp user state writer edge, decoded CFI and raw LSDA, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/fp-risk.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
