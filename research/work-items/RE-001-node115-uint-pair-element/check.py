"""RE-001 #3929. Unsigned pair sequence element MessagePack FDE in the unassigned S3 residual."""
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
ROOT, RES, GROW = 0x531cfc0, 0x5963a10, 0x5963650
LOC, GOT, PANIC = 0x64a46c8, 0x64df520, 0x1681da0
CALL = {RES: "do_reserve_and_handle", GROW: "finish_grow",
        0x57ceba0: "write_array_len", 0x57cee80: "write_array_len",
        0x57d00b0: "write_uint", 0x57cfd20: "write_uint",
        0x5324f50: "SerializeTuple$GT$3end", 0x5325140: "SerializeTuple$GT$3end"}
DESTS = {ROOT: [0x57ceba0, 0x57cee80, 0x57d00b0, 0x57d00b0, 0x5324f50,
                0x57cfd20, 0x57cfd20, 0x5325140, GROW, RES, RES, LOC, GOT]}
SITES = [0x52f2171, 0x52f22cd, 0x52f23e6, 0x52f248e, 0x52f25f4, 0x52f2732]
PATHS = {ROOT: [(0x52f1fc0, site, ROOT) for site in SITES]}


def location(obj, ref, read, links):
    # Separate the compiler's filename relocation from the code's PC32.
    data = obj.get_section(ref["st_shndx"])
    rel = obj.get_section_by_name(".rela"+data.name)
    r, = rel.iter_relocations()
    if not ((r["r_info_type"], r["r_offset"], r["r_addend"]) == (1, 0, 0)):
        raise AssertionError()
    sym = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
    filename = obj.get_section(sym["st_shndx"]).data()
    if not (ref["st_value"] == sym["st_value"] == 0):
        raise AssertionError()
    _, size, line, col = struct.unpack("<QQII", data.data())
    if not (filename[:size].endswith(b"/src/encode.rs")):
        raise AssertionError()
    _, length, row, column = struct.unpack("<QQII", read(LOC, 24))
    if not (links[LOC] == 0x43ec7e):
        raise AssertionError()
    if not (length == 61 and read(links[LOC], length).endswith(b"/rmp-serde/src/encode.rs")):
        raise AssertionError()
    if not ((line, col) == (row, column) == (525, 17)):
        raise AssertionError()
    return dict(file_va=links[LOC], file_length=length, line=row, column=column)


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    print("Linux AMD64 node #115", prior.SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}

    links = {a: t for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    with (Path("research/work-items") / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(f, delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    defs = {}
    for path in (out / "element").glob("seq.seq.*.rcgu.o"):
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
        if not (fde["section"] == ".text" and not fde["lsda"]):
            raise AssertionError()
        if not (ledger[a] == fde["end"] == 0x531d2a3):
            raise AssertionError()
        def insns_at(base):
            return {i.address: i for i in prior.insns(read(base, fdes[base]["end"]-base), base)}
        parent = list(insns_at(0x52f1fc0).values())
        if not ([i.address for i in parent if i.mnemonic == "call" and i.op_str == hex(ROOT)] == SITES):
            raise AssertionError()
        for site, base in zip(SITES, ("rbx", "r15", "rbx", "rbp", "rbx", "rbp"), strict=True):
            index = next(j for j, ins in enumerate(parent) if ins.address == site)
            first, second = parent[index-4:index-2]
            if not (first.mnemonic == second.mnemonic == "mov"):
                raise AssertionError()
            if not (first.op_str == f"rdx, qword ptr [{base}]"):
                raise AssertionError()
            if not (second.op_str == f"rcx, qword ptr [{base} + 8]"):
                raise AssertionError()
        body = insns_at(a)
        if not (body[0x531d074].op_str.endswith(", 0x92")):
            raise AssertionError()
        if not (body[0x531d103].op_str.endswith(", 0x92")):
            raise AssertionError()
        if not (body[0x531d17a].mnemonic == "cmp" and body[0x531d17a].bytes.hex() == "83f8ff"):
            raise AssertionError()
        if not (body[0x531d17d].op_str == "0x531d296"):
            raise AssertionError()
        if not (prior.target(body[0x531d296]) == LOC and prior.target(body[0x531d29d]) == GOT):
            raise AssertionError()
        if not (links[GOT] == PANIC and prior.target(insns_at(PANIC)[0x1681da7]) == 0x46eadd):
            raise AssertionError()
        if not (read(0x46eadd, 28) == b"attempt to add with overflow"):
            raise AssertionError()
        tag = "rmp-serde MaybeUnknownLengthCompound::serialize_element"
        name, = [s for s in defs if "rmp_serde..encode..MaybeUnknownLengthCompound" in s
                 and "SerializeSeq$GT$17serialize_element" in s and defs[s][2]["st_size"] == n]
        path, obj, sym = defs[name]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if not (sym["st_value"] == 0 and len(raw) == sym["st_size"] == n):
            raise AssertionError((name, len(raw), n))
        if not (obj.get_section_by_name(".gcc_except_table."+name) is None):
            raise AssertionError()
        rel = obj.get_section_by_name(".rela"+sec.name)
        fields = []
        for r, dest in zip(rel.iter_relocations(), dests, strict=True):
            ref = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
            k, off = r["r_info_type"], r["r_offset"]
            if not (r["r_addend"] == -4 and raw[off:off+4] == bytes(4)):
                raise AssertionError()
            field = dict(offset=off, width=4, kind=k, addend=-4, destination=dest, symbol=ref.name)
            if not ref.name:
                field["symbol"] = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.").removeprefix("unlikely.")
            if dest == LOC:
                if not (k == 2 and field["symbol"].startswith(".data.rel.ro.")):
                    raise AssertionError()
                field["location"] = location(obj, ref, read, links)
            elif dest == GOT:
                if not (k == 9 and "panic_const_add_overflow" in ref.name):
                    raise AssertionError()
                field["resolved"] = PANIC
            else:
                if not (k == 4 and CALL[dest] in field["symbol"] and dest in fdes):
                    raise AssertionError()
                if not (bound.setdefault(dest, field["symbol"]) == field["symbol"]):
                    raise AssertionError()
            fields.append(field)
        native = read(a, n)
        metrics = check(a, raw, fields, b"", native, b"")
        print(hex(a), n, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"], "fixed")
        item = dict(start=a, end=a+n, fde=fde["fde"],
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
        for i in range(n+1):
            bad = bytearray(native)
            if i == n:
                bad.pop()
            else:
                bad[i] ^= 1
            try:
                check(a, raw, fields, b"", bad, b"")
            except AssertionError as e:
                if not (str(e) in ("instruction", "destination", "extent")):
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
        w = dict(id=f"node115-uint-pair-element-{a:x}", component="foundation", dependency="vendored-crates", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} MessagePack (u64,u64) ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO rmp-serde 1.3.0 probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, six pair loads, checked-add Location and decoded CFI, equal-size compiler symbol",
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
