"""RE-001 #3929. Clearinghouse Oracle writers in the unassigned S3 residual."""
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
from replay import frames, stable_names, check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
OWNED, FALLIBLE = 0x5180290, 0x5180a30
TEXT = {0x93e7cc: b"oracle", 0x459fb8: b"pxs2", 0x91e8f3: b"err_dur_guard", 0x91e900: b"ror",
        0x45a1ac: b"msoe", 0x91e9f7: b"MidToSpotOracleEmaTracker", 0x91e9ea: b"e",
        0x91ea10: b"g", 0x45a10c: b"lmpe", 0x45a000: b"pmpo", 0x45a050: b"pmep",
        0x45a048: b"psro", 0x45a06c: b"mpcg"}
CALL = {0x57ce100: "write_map_len", 0x57ceba0: "write_array_len", 0x5963a10: "do_reserve_and_handle"}
for tag, addresses in [
        ("write_str", [0x57cf5d0, 0x57cf860]), ("collect_seq", [0x5281c30, 0x52998b0]),
        ("ErrDurGuard", [0x4d9cfe0, 0x4d9ca80]), ("Ror", [0x50bbd70, 0x50bba10]),
        ("nested5begin", [0x52f0760, 0x52f06e0]),
        ("L1Map", [0x4daa790, 0x4daa870, 0x4daa5c0, 0x4da9be0]),
        ("5field", [0x520a6d0, 0x520a530, 0x520bba0, 0x520cb30, 0x520bd40, 0x520d3d0])]:
    CALL.update(dict.fromkeys(addresses, tag))
CASES = [
    (OWNED, 1200, "owned",
     [0x5281c30, 0x4d9cfe0, 0x50bbd70, 0x45a1ac, 0x57cf5d0, 0x91e9f7, 0x52f0760,
      0x91e9ea, 0x57cf5d0, 0x4daa790, 0x91ea10, 0x57cf5d0, 0x4d9cfe0, 0x45a10c,
      0x57cf5d0, 0x4daa870, 0x520a6d0, 0x45a000, 0x520a530, 0x45a050, 0x520a530,
      0x520bba0] + [0x5963a10]*7, (0x5aec1f0, 0x5aec51f, OWNED)),
    (FALLIBLE, 894, "fallible",
     [0x57ce100, 0x57ceba0, 0x459fb8, 0x57cf860, 0x52998b0, 0x91e8f3, 0x57cf860,
      0x4d9ca80, 0x91e900, 0x57cf860, 0x50bba10, 0x45a1ac, 0x57cf860, 0x91e9f7,
      0x52f06e0, 0x91e9ea, 0x57cf860, 0x4daa5c0, 0x91ea10, 0x57cf860, 0x4d9ca80,
      0x45a10c, 0x57cf860, 0x4da9be0, 0x520cb30, 0x45a000, 0x520bd40, 0x45a050,
      0x520bd40, 0x520d3d0], (0x5aec940, 0x5aecc22, FALLIBLE))]
KEYS = [(0x5aec1f0, 0x5aec4f4, 0x93e7cc), (0x5aec940, 0x5aecbf5, 0x93e7cc),
        (0x520cb30, 0x520cb4e, 0x45a048), (0x520d3d0, 0x520d3ee, 0x45a06c)]


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    print("Linux AMD64 node #115", prior.SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    with (Path("research/work-items") / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(f, delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    subprocess.run(["bash", HERE / "build.sh", out], check=True)

    rows, blob = [], b""
    target_frames = dict(frames(prior.NODE, {(a, fdes[a]["end"]) for a, *_ in CASES}))
    for parent, site, dest in KEYS:
        ins, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == site]
        if not (ins.mnemonic == "lea" and site + ins.size + ins.disp == dest):
            raise AssertionError()
    if not (read(0x520a710, 4) == b"psro" and read(0x520bbe0, 4) == b"mpcg"):
        raise AssertionError()
    helpers = {}
    for a, expected, sink, dests, edge in CASES:
        edges = [edge]
        fde = fdes[a]
        n = fde["end"] - a
        if not (n == expected):
            raise AssertionError()
        if not (fde["section"] == ".text" and not fde["lsda"] and ledger[a] == a+n):
            raise AssertionError()
        native = read(a, n)
        for parent, site, target in edges:
            ins, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == site]
            if not (ins.mnemonic == "call" and prior.target(ins) == target):
                raise AssertionError()
        for location, literal in TEXT.items():
            if not (read(location, len(literal)) == literal):
                raise AssertionError()
        defs = {}
        for path in (out / "oracle").glob("replies.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and sym.name:
                    defs[sym.name] = (path, obj, sym)
        name, = [k for k in defs if "replies..Oracle$u20" in k
                 and defs[k][2]["st_size"] == n]
        path, obj, sym = defs[name]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if not (len(raw) == n and sym["st_value"] == 0):
            raise AssertionError()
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
            symbol = ref.name or obj.get_section(ref["st_shndx"]).name
            field["symbol"] = symbol
            if dest in TEXT:
                owner = obj
                if ref["st_shndx"] == "SHN_UNDEF":
                    _, owner, ref = defs[ref.name]
                data = owner.get_section(ref["st_shndx"])
                pos = ref["st_value"]
                if not (k == 2 and data.data()[pos:pos+len(TEXT[dest])] == TEXT[dest]):
                    raise AssertionError()
                field.update(section=data.name, literal=TEXT[dest].decode())
            else:
                if not (k == 4 and CALL[dest] in symbol and dest in fdes):
                    raise AssertionError()
                if dest not in helpers:
                    _, other, callee = defs[symbol.removeprefix(".text.")]
                    code = other.get_section(callee["st_shndx"])
                    size = fdes[dest]["end"] - dest
                    x, y = code.data(), read(dest, size)
                    if not (len(x) == callee["st_size"]):
                        raise AssertionError()
                    h = dict(start=dest, role=CALL[dest], source_size=len(x), target_size=size,
                             source_sha256=sha(x), target_sha256=sha(y))
                    if len(x) == size:
                        rr = other.get_section_by_name(".rela"+code.name)
                        sites = []
                        for q in rr.iter_relocations():
                            if not (q["r_info_type"] in (2, 4, 9) and q["r_addend"] == -4):
                                raise AssertionError()
                            sites.append(q["r_offset"])
                        mask = {o+i for o in sites for i in range(4)}
                        h.update(offsets=sites, differences=[i for i in range(size) if i not in mask and x[i] != y[i]])
                    helpers[dest] = h
                    print(hex(dest), CALL[dest], len(x), size, len(h["differences"]) if "differences" in h else "extent")
            fields.append(field)
        metrics = check(a, raw, fields, b"", native, b"")
        cfi = target_frames[a, a+n]
        local_frames = frames(path, {(0, n)})
        if not (len(cfi) > 1 and local_frames and all(rows_ == cfi for _, rows_ in local_frames)):
            raise AssertionError()
        print(hex(a), n, sink, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"],
              "fixed", len(cfi)-1, "CFI rows")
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
            else:
                raise AssertionError("accepted negative")
        rows.append(dict(start=a, end=a+n, fde=fde["fde"], symbol=name, relocations=fields,
                         source_body_sha256=sha(raw), target_body_sha256=sha(native), comparison=metrics,
                         source_offset=len(blob), edges=edges, cfi=cfi, sink=sink))
        blob += raw
    print("2096 negatives rejected, no helper credit")
    return blob, dict(target_sha256=prior.SHA, records=rows, key_sites=KEYS, helpers=list(helpers.values()))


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
        w = dict(id=f"node115-oracle-writers-{a:x}", component="risk", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"Clearinghouse Oracle, {row['sink']} MessagePack Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO Oracle serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, rmp-serde caller edges and decoded CFI, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        for w in windows:
            upsert_windows([w], shard=f"research/byte-windows/fp-{w['component']}.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
