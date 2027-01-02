"""RE-001 #3929. ActionTracker serializers in the unassigned S3 residual."""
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
FALLIBLE, JSON, OWNED = 0x518bd50, 0x518c000, 0x518c2b0
T, V, Q, S = 0x91f350, 0x91f353, 0x91f356, 0x91f359
TEXT = {T: b"eti", V: b"vtr", Q: b"qre", S: b"sta", 0x91f36e: b"at2", 0x459f78: b"Time",
        0x91c251: b"internal error: entered unreachable code", 0x938282: b"vas", 0x938285: b"qsf"}
GOT = {0x64e0b08: 0x5c54800, 0x64df730: 0x1680e60, 0x64df520: 0x1681da0}
LOC = {0x64a1eb8: (664, 42), 0x64a3b90: (2022, 9)}
STR, KEY, GROW = 0x57cf860, 0x510d230, 0x5963a10
CALL = {0x57ce100: "write_map_len", 0x57ceba0: "write_array_len", GROW: "do_reserve_and_handle",
        STR: "write_str", 0x57cf5d0: "write_str", 0x5307510: "collect_str", 0x4fcd720: "collect_str",
        0x5963650: "finish_grow", 0x57d0b20: "Marker5to_u8", KEY: "serialize_key",
        0x5072220: "serialize_entry", 0x520a2f0: "3end", 0x52f9680: "5timed",
        0x5c54800: "Error6syntax", 0x1680e60: "panicking5panic", 0x1681da0: "panic_const_add_overflow"}
CALL.update(dict.fromkeys([0x53706e0, 0x5370ba0, 0x5372c10, 0x593de40, 0x593e040, 0x593db30], "Nested"))
CASES = [
    (FALLIBLE, 687, "fallible MessagePack",
     [0x57ce100, 0x57ceba0, T, STR, 0x5307510, V, STR, 0x53706e0, Q, STR, 0x57d0b20,
      S, STR, 0x593de40, 0x5963650, GROW], (0x528a930, 0x528ac31, FALLIBLE)),
    (JSON, 678, "pretty JSON",
     [T, KEY, 0x4fcd720, V, KEY, 0x5372c10, Q, 0x5072220, S, KEY, 0x593e040, 0x520a2f0,
      0x64e0b08, 0x91c251, 0x64a1eb8, 0x64df730, GROW, GROW, GROW, GROW, 0x64a3b90, 0x64df520],
     (0x5048750, 0x5048b2d, JSON)),
    (OWNED, 841, "owned MessagePack",
     [0x459f78, 0x52f9680, 0x5370ba0, 0x57d0b20, S, 0x57cf5d0, 0x593db30] + [GROW]*8,
     (0x528a930, 0x528acc4, OWNED))]
KEYS = [(0x518c8d0, 0x518c992, 0x91f36e), (0x518c690, 0x518c747, 0x91f36e),
        (0x593de40, 0x593debc, 0x938282), (0x593de40, 0x593dfc6, 0x938285)]


def object_cfi(path, obj, section_index, size):
    # Both the JSON root and its tracker callee have size 678 in one CGU.
    # Select the FDE whose initial-location relocation names this section.
    rel = obj.get_section_by_name(".rela.eh_frame")
    table = obj.get_section(rel["sh_link"])
    pc, = [r for r in rel.iter_relocations()
           if table.get_symbol(r["r_info_sym"])["st_shndx"] == section_index]
    if not (pc["r_info_type"] == 2 and pc["r_addend"] == 0):
        raise AssertionError()
    pos = pc["r_offset"] - 8
    listing = subprocess.check_output(["readelf", "-wF", path], text=True)
    entry, = [b for b in listing.split("\n\n") if " FDE " in b and int(b.split()[0], 16) == pos]
    head, *body = entry.splitlines()
    if not (tuple(int(x, 16) for x in head.split("pc=")[1].split()[0].split("..")) == (0, size)):
        raise AssertionError()
    rows = []
    for line in body:
        words = line.split()
        if words[0] != "LOC":
            words[0] = hex(int(words[0], 16))
        rows.append(" ".join(words))
    return rows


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
    if not (image[0x5caa57:].startswith(b"struct ActionTracker with 4 elements")):
        raise AssertionError()
    if not (image[0x5ca8d5:].startswith(b"struct L1VoteStakes with 2 elements")):
        raise AssertionError()
    dyn = {a: d for a, t, d in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
    helpers = {}
    for a, expected, sink, dests, edge in CASES:
        edges = ([(0x518c690, 0x518c759, 0x5091720), (0x5091720, 0x5091831, 0x5048750)]
                 if a == JSON else [(0x518c8d0, 0x518ca89, 0x528a930)]) + [edge]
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
        for path in (out / "epoch").glob("replies.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and sym.name:
                    defs[sym.name] = (path, obj, sym)
        name, = [k for k in defs if "replies..EpochVote" in k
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
            elif dest in LOC:
                owner = obj
                if ref["st_shndx"] == "SHN_UNDEF":
                    _, owner, ref = defs[ref.name]
                if not (k == 2 and dyn[dest] == 0x449ad3):
                    raise AssertionError()
                if not (read(dyn[dest], 59).endswith(b"serde_json/src/ser.rs")):
                    raise AssertionError()
                if not (struct.unpack("<QII", read(dest+8, 16)) == (59, *LOC[dest])):
                    raise AssertionError()
                if not (struct.unpack_from("<II", owner.get_section(ref["st_shndx"]).data(),
                                          ref["st_value"]+16) == LOC[dest]):
                    raise AssertionError()
                field.update(line=LOC[dest][0], column=LOC[dest][1])
            else:
                if dest in GOT:
                    if not (k == 9 and dyn[dest] == GOT[dest]):
                        raise AssertionError()
                    dest = GOT[dest]
                    field.update(pointee=dest)
                else:
                    if not (k == 4):
                        raise AssertionError()
                if not (CALL[dest] in symbol and dest in fdes):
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
                        for q in rr.iter_relocations() if rr else ():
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
        if not (len(cfi) > 1 and object_cfi(path, obj, sym["st_shndx"], n) == cfi):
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
    print("2209 negatives rejected, no helper credit")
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
        w = dict(id=f"node115-action-tracker-{a:x}", component="staking", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"ActionTracker, {row['sink']} Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO ActionTracker serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, validator tracker caller edges and decoded CFI, equal-size compiler symbol",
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
