"""RE-001 #3929. Trade direction override writer in the unassigned S3 residual."""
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
from replay import frames
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
ROOT, SIDE, ESC, RES = 0x5a25f90, 0x57d3b20, 0x50a3510, 0x5963a10
HEX, TABLE, COPY, FAIL = 0x64e13e0, 0x64e13d8, 0x64df508, 0x64df498
OUTER, INNER = 0x938df4, 0x938e20
LITERAL = {
    0x93a7eb: b"Na", 0x451990: b"AutoDeleveraging", 0x93a857: b"BolePartialLiquidation",
    0x93a7fc: b"LiquidatedIsolated", 0x93a80e: b"Settlement", 0x93a82e: b"SpotDustConversion",
    0x93a7ed: b"LiquidatedCross", 0x93a818: b"NetChildVaultPositions", 0x454eb0: b"LiquidatedMarket",
    0x93a86d: b"OutcomeUserAction", 0x93a87e: b"SplitOutcome", 0x93a840: b"BoleBackstopLiquidation",
    0x93a896: b"NegateOutcome", 0x93a8a3: b"MergeQuestion", 0x93a88a: b"MergeOutcome",
    0x935ec9: b"A", 0x935ec5: b"B",
}
CALL = {ESC: "format_escaped_str_contents", RES: "do_reserve_and_handle",
        SIDE: "direction..Side", 0x5963650: "finish_grow"}
SLOT = {TABLE: ("ESCAPE", 0x946dcc), HEX: ("HEX_DIGITS", 0x946ecc),
        FAIL: ("handle_error", 0x141e264), COPY: ("memcpy", None)}
DESTS = {
    ROOT: [OUTER, 0x93a7eb, 0x451990, 0x93a857, 0x93a7fc, 0x93a80e, 0x93a82e, 0x93a7ed,
           ESC, SIDE, 0x93a818, 0x454eb0, 0x93a86d, ESC, INNER, 0x93a87e, 0x93a840, ESC,
           0x93a896, 0x93a8a3, 0x93a88a, ESC] + [RES]*25,
    SIDE: [0x935ec9, 0x935ec5, ESC, RES, RES, RES],
    ESC: [TABLE, HEX, COPY, HEX, RES, RES, HEX, RES, COPY, RES],
    RES: [FAIL, 0x5963650, FAIL],
}
PATHS = {
    ROOT: [(0x51cb3e0, 0x51cb523, 0x5209c10), (0x5209c10, 0x5209c24, 0x5089750),
           (0x5089750, 0x508980a, ROOT)],
}


def jump_tables(obj, sec, name, native, table):
    rel = obj.get_section_by_name(".rela.rodata."+name)
    if not (obj.get_section_by_name(".rodata."+name).data() == bytes(60)):
        raise AssertionError()
    if not (len(table) == 60 and rel.num_relocations() == 15):
        raise AssertionError()
    starts = {i.address for i in prior.insns(native, ROOT)}
    entries = []
    for i, r in enumerate(rel.iter_relocations()):
        ref = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        if not (obj.get_section(ref["st_shndx"]).name == sec.name):
            raise AssertionError()
        if not (r["r_info_type"] == 2 and r["r_offset"] == i*4):
            raise AssertionError()
        base = OUTER if i < 11 else INNER
        placed = base + struct.unpack_from("<i", table, i*4)[0]
        # R_X86_64_PC32 has P at the individual cell, dispatch adds the table base.
        local = ROOT + ref["st_value"] + r["r_addend"] - (OUTER + i*4 - base)
        if not (placed == local and placed in starts):
            raise AssertionError()
        entries.append(dict(base=base, index=(OUTER+i*4-base)//4, target=placed, addend=r["r_addend"]))
    return entries


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    print("Linux AMD64 node #115", prior.SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    dyn = elf.get_section_by_name(".rela.dyn")
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", dyn.data()) if k == 8}
    if not ([(k & 0xffffffff, elf.get_section(dyn["sh_link"]).get_symbol(k >> 32).name)
            for a, k, t in struct.iter_unpack("<QQq", dyn.data()) if a == COPY] == [(6, "memcpy")]):
        raise AssertionError()

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    with (Path("research/work-items") / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(f, delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    defs = {}
    for path in (out / "kind").glob("replies.*.rcgu.o"):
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
        if a in PATHS:
            if not (ledger[a] == fde["end"]):
                raise AssertionError()
            tag = "Kind"
            name, = [s for s in defs if "replies.."+tag+"$GT$9serialize" in s]
        else:
            name = bound[a]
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
            addend = 40 if dest == INNER else -4
            if not (r["r_addend"] == addend and raw[off:off+4] == bytes(4)):
                raise AssertionError()
            field = dict(offset=off, width=4, kind=k, addend=addend, destination=dest, symbol=ref.name)
            if dest in CALL:
                if not (k == 4 and CALL[dest] in ref.name and dest in fdes):
                    raise AssertionError()
                if not (bound.setdefault(dest, ref.name) == ref.name):
                    raise AssertionError()
            elif dest in SLOT:
                role, addr = SLOT[dest]
                if not (k == 9 and role in ref.name and links.get(dest) == addr):
                    raise AssertionError()
                field["resolved"] = addr or "memcpy"
                if dest in (HEX, TABLE):
                    _, provider, data = defs[ref.name]
                    size = data["st_size"]
                    if not (size == (16 if dest == HEX else 256)):
                        raise AssertionError()
                    start = data["st_value"]
                    value = provider.get_section(data["st_shndx"]).data()[start:start+size]
                    if not (value == read(addr, size)):
                        raise AssertionError()
                    field["data_sha256"] = sha(value)
            else:
                owner = obj
                if ref["st_shndx"] == "SHN_UNDEF":
                    _, owner, ref = defs[ref.name]
                data = owner.get_section(ref["st_shndx"])
                pos = ref["st_value"]
                if not (k == 2):
                    raise AssertionError()
                field["section"] = data.name
                if dest in (OUTER, INNER):
                    if not (data.name == ".rodata."+name and pos == 0):
                        raise AssertionError()
                else:
                    literal = LITERAL[dest]
                    if not (data.data()[pos:pos+len(literal)] == literal == read(dest, len(literal))):
                        raise AssertionError()
                    field["literal"] = literal.decode()
            fields.append(field)
        native = read(a, n)
        metrics = check(a, raw, fields, b"", native, b"")
        print(hex(a), n, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"], "fixed")
        item = dict(start=a, end=a+n, fde=fde["fde"], symbol=name, relocations=fields,
                    source_body_sha256=sha(raw), target_body_sha256=sha(native), comparison=metrics)
        if a not in PATHS:
            helpers[hex(a)] = item
            continue
        cfi = targets[a, a+n]
        local_frames = frames(path, {(0, n)})
        if not (len(cfi) > 1 and local_frames and all(rows_ == cfi for _, rows_ in local_frames)):
            raise AssertionError()
        print(tag, len(cfi)-1, "equal CFI rows")
        for parent, site, target in PATHS[a]:
            ins, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == site]
            if not (ins.mnemonic == ("jmp" if site in (0x5209c24, 0x508980a) else "call")):
                raise AssertionError()
            if not (prior.target(ins) == target):
                raise AssertionError()
        if not (n == 1954 and len(fields) == 47):
            raise AssertionError()
        if not (read(0x91fb1d, 18) == b"trade_dir_override"):
            raise AssertionError()
        if not (read(0x5209c18, 12) == bytes.fromhex("488d35") + struct.pack("<i", 0x91fb1d-0x5209c1f) + bytes.fromhex("ba12000000")):
            raise AssertionError()
        table = read(OUTER, 60)
        item["dispatch"] = jump_tables(obj, sec, name, native, table)
        item["table_hex"] = table.hex()
        for i in range(60):
            bad = bytearray(table)
            bad[i] ^= 1
            try:
                jump_tables(obj, sec, name, native, bad)
            except AssertionError:
                rejected += 1
            else:
                raise AssertionError("accepted bad dispatch")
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
    print(rejected, "mutations rejected, 15 jump targets checked, no helper credit")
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
    if not (BIN.read_bytes() == raw and DOC.read_bytes() == record):
        raise AssertionError()
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    windows = []
    for i, row in enumerate(doc["records"]):
        a, end = row["start"], row["end"]
        w = dict(id=f"node115-trade-dir-override-{a:x}", component="orderbook", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"TradeAuxEvent trade_dir_override compact JSON Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO orderbook serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, TradeAuxEvent edges and decoded CFI, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/fp-orderbook.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
