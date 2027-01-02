"""RE-001 #3929. Spot token writers in the unassigned S3 residual."""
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
OWNED, FALLIBLE = 0x5a29060, 0x5a28c40
HEX, HEX_BODY = 0x64e4d08, 0x2eabb50
FROZEN = 0x5ab08e0
TEXT = {0x93a355: b"frozen_users", 0x4592b8: b"deployer", 0x45a1e4: b"spec", 0x93a2e8: b"spots",
        0x93a2ed: b"deploy_time", 0x459f78: b"Time", 0x93a2f8: b"deploy_gas_wei"}
CALL = {0x52ca1d0: "collect_seq", 0x5963650: "finish_grow", 0x5963a10: "do_reserve_and_handle"}
TAIL = [0x5aadb30, 0x5aae6d0, 0x5aae350, 0x5aaf120, 0x5ab0db0, 0x5aaf370, 0x5ab05b0, 0x5aafb70]
FALL_TAIL = [0x5aafec0, 0x5aae800, 0x5aae940, 0x5ab0460, 0x5ab0400, 0x5ab0840, 0x5ab08e0, 0x5ab0040]
for tag, addresses in [
        ("write_map_len", [0x57cdfd0, 0x57ce100]), ("write_array_len", [0x57cee80, 0x57ceba0]),
        ("write_str", [0x57cf5d0, 0x57cf860]), ("collect_seq", [0x52cfd70, 0x52949e0]),
        ("TokenSpec", [0x5a29520, 0x5a297f0]), ("5timed", [0x52f9680, 0x52fd6d0]),
        ("write_uint", [0x57cfd20, 0x57d00b0]), ("5field", TAIL + FALL_TAIL)]:
    CALL.update(dict.fromkeys(addresses, tag))
CASES = [
    (OWNED, 1211, "owned",
     [0x57cdfd0, 0x57cee80, HEX, 0x57cf5d0, 0x5a29520, 0x52cfd70, 0x93a2ed,
      0x57cf5d0, 0x459f78, 0x52f9680, 0x93a2f8, 0x57cf5d0, 0x57cfd20]
     + TAIL + [0x5963a10]*7, [0x52fbefb]),
    (FALLIBLE, 1052, "fallible",
     [0x57ce100, 0x57ceba0, 0x4592b8, 0x57cf860, HEX, 0x57cf860, 0x45a1e4, 0x57cf860,
      0x5a297f0, 0x93a2e8, 0x57cf860, 0x52949e0, 0x93a2ed, 0x57cf860, 0x459f78,
      0x52fd6d0, 0x93a2f8, 0x57cf860, 0x57d00b0] + FALL_TAIL + [0x5963650, 0x5963a10],
      [0x52fbd8b, 0x52fbdc9, 0x52fbecd]),
    (FROZEN, 319, "fallible frozen_users", [0x93a355, 0x57cf860, 0x52ca1d0, 0x5963650, 0x5963a10],
     [0x5a28f35])]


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
    got = elf.get_section_by_name(".got")
    if not (got["sh_addr"] <= HEX <= got["sh_addr"] + got["sh_size"] - 8):
        raise AssertionError()
    slot, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == HEX]
    if not (slot["r_info_type"] == 8 and slot["r_addend"] == HEX_BODY and HEX_BODY in fdes):
        raise AssertionError()
    if not (read(0x5ab0603, 3) == bytes.fromhex("833a01")):
        raise AssertionError()
    if not (b"deployer" in read(OWNED, 1211) and b"spec" in read(OWNED, 1211)):
        raise AssertionError()
    helpers = {}
    for a, expected, sink, dests, edge in CASES:
        edges = [(FALLIBLE if a == FROZEN else 0x52fbca0, site, a) for site in edge]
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
        for path in (out / "tokens").glob("replies.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and sym.name:
                    defs[sym.name] = (path, obj, sym)
        token = "replies5field" if a == FROZEN else "replies..TokenInfo$u20"
        name, = [k for k in defs if token in k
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
            elif dest == HEX:
                if not (k == 9 and "to_hex_raw" in symbol):
                    raise AssertionError()
                field.update(pointee=HEX_BODY)
            else:
                if not (k == 4 and CALL[dest] in symbol and dest in fdes):
                    raise AssertionError()
                if dest != FROZEN and dest not in helpers:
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
                        sites, addends = [], []
                        for q in rr.iter_relocations():
                            if not (q["r_info_type"] in (2, 4, 9)):
                                raise AssertionError()
                            if q["r_addend"] != -4:
                                if not ((dest, q["r_info_type"], q["r_offset"], q["r_addend"]) == (0x5aaf370, 2, 61, 6)):
                                    raise AssertionError()
                            addends.append(q["r_addend"])
                            sites.append(q["r_offset"])
                        mask = {o+i for o in sites for i in range(4)}
                        h.update(offsets=sites, addends=addends, differences=[i for i in range(size) if i not in mask and x[i] != y[i]])
                    helpers[dest] = h
                    print(hex(dest), CALL[dest], len(x), size, len(h["differences"]) if "differences" in h else "extent")
            fields.append(field)
        if a == FROZEN:
            if not (rows[1]["relocations"][25]["symbol"].removeprefix(".text.") == name):
                raise AssertionError()
            if not (read(0x5ab0920, 3) == bytes.fromhex("833a01")):
                raise AssertionError()
            if not (read(0x5ab0937, 1) == b"\xe9"):
                raise AssertionError()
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
    print("2585 negatives rejected, three complete FDEs only")
    return blob, dict(target_sha256=prior.SHA, records=rows, helpers=list(helpers.values()))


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
        w = dict(id=f"node115-token-info-writers-dual-{a:x}", component="assets", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"Spot TokenInfo, {row['sink']} MessagePack Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO TokenInfo serializer probe",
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
