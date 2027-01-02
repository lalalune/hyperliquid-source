"""RE-001 #3929. Compact JSON Fill FDE in the unassigned S3 residual."""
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
ROOT, RES, EXTEND, SYNTAX = 0x514c900, 0x5963a10, 0x5b2c010, 0x64e0b08
TAIL = {0x5209e50: (0x459eb4, b"hash", 0x5073b20),
        0x5209a80: (0x91e457, b"liquidation", 0x5081bd0),
        0x5209e90: (0x458f48, b"feeToken", 0x506bee0)}
# (target key VA, key, entry) or an outlined field adapter.
FIELDS = [(0x459ec0, b"coin", 0x506bee0), (0x91e41b, b"px", 0x507efc0),
          (0x91e41d, b"sz", 0x507efc0), (0x45a034, b"side", 0x5084500),
          (0x459e8c, b"time", 0x5077210), (0x91e41f, b"startPosition", 0x507efc0),
          (0x91e42c, b"dir", 0x509a4c0), (0x91e42f, b"closedPnl", 0x507efc0),
          0x5209e50, (0x91e438, b"oid", 0x508b2c0), (0x91e43b, b"crossed", 0x5079cc0),
          (0x91e442, b"fee", 0x507efc0), (0x91e445, b"builderFee", 0x507efc0),
          (0x91e44f, b"tid", 0x5077210), (0x91e452, b"cloid", 0x507edc0),
          0x5209a80, 0x5209e90, (0x91e462, b"feeTrialEscrow", 0x507efc0),
          (0x91e470, b"builder", 0x5072c50), (0x91e477, b"twapId", 0x506acd0),
          (0x91e47d, b"deployerFee", 0x507efc0), (0x91e488, b"priorityGas", 0x5076700)]
LITERAL = {x[0]: x[1] for x in FIELDS if isinstance(x, tuple)}
LITERAL[0x91e3dc] = b"}"
CALL = {x[2]: "serialize_entry" for x in FIELDS if isinstance(x, tuple)}
CALL.update({EXTEND: "extend_from_slice", RES: "do_reserve_and_handle", **dict.fromkeys(TAIL, "5field")})
SLOT = {SYNTAX: ("6syntax", 0x5c54800)}
# v0 type selectors, including u64 (y), bool (b) and hex array lengths.
TYPES = {0x506bee0: "4Coin", 0x507efc0: "6Number", 0x5084500: "4Side",
         0x5077210: "serialize_entryeyE", 0x509a4c0: "6String", 0x508b2c0: "3Oid",
         0x5079cc0: "serialize_entryebE", 0x507edc0: "3HexKj10_", 0x5072c50: "3HexKj14_",
         0x506acd0: "6OptionyE", 0x5076700: "3Gas", 0x5209e50: "3HexKj20_",
         0x5209a80: "11Liquidation", 0x5209e90: "4Coin"}
DESTS = {ROOT: [va for x in FIELDS for va in ([x] if isinstance(x, int) else [x[0], x[2]])]
                + [0x91e3dc, EXTEND, SYNTAX, RES]}
PATHS = {ROOT: [(0x50785c0, 0x50786f7, ROOT), (0x5078c20, 0x5078d65, ROOT),
                (0x5078c20, 0x5078e85, ROOT), (0x50e5300, 0x50e53f3, ROOT)]}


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
    for path in (out / "fill").glob("replies.*.rcgu.o"):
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
        if not (ledger[a] == fde["end"] == 0x514ce06):
            raise AssertionError()
        if not (read(0x5078eb6, 7) == bytes.fromhex("4981c628010000")):
            raise AssertionError()
        tag = "Fill"
        name, = [s for s in defs if "4Fill" in s and "9Serialize9serialize" in s and defs[s][2]["st_size"] == n]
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
            if dest in CALL:
                if not ref.name:
                    field["symbol"] = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                if not (k == 4 and CALL[dest] in field["symbol"] and dest in fdes):
                    raise AssertionError()
                if dest in TYPES:
                    if not (TYPES[dest] in field["symbol"]):
                        raise AssertionError(field)
                if not (bound.setdefault(dest, field["symbol"]) == field["symbol"]):
                    raise AssertionError()
            elif dest in SLOT:
                role, addr = SLOT[dest]
                if not (k == 9 and role in ref.name and links.get(dest) == addr):
                    raise AssertionError()
                field["resolved"] = addr
            else:
                owner = obj
                if ref["st_shndx"] == "SHN_UNDEF":
                    _, owner, ref = defs[ref.name]
                data = owner.get_section(ref["st_shndx"])
                pos = ref["st_value"]
                if not (k == 2):
                    raise AssertionError()
                field["section"] = data.name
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
        raise AssertionError(bound)
    for dest, symbol in bound.items():
        _, obj, sym = defs[symbol]
        sec = obj.get_section(sym["st_shndx"])
        x, y = sec.data(), read(dest, fdes[dest]["end"]-dest)
        h = dict(role=CALL[dest], source_size=len(x), target_size=len(y),
                 source_sha256=sha(x), target_sha256=sha(y))
        if dest in TAIL:
            va, key, entry = TAIL[dest]
            if not (read(va, len(key)) == key):
                raise AssertionError()
            if not (any(i.mnemonic == "lea" and i.address+i.size+i.disp == va
                       for i in prior.insns(y, dest))):
                raise AssertionError()
            if not (entry in fdes and any(i.mnemonic == "jmp" and prior.target(i) == entry
                                         for i in prior.insns(y, dest))):
                raise AssertionError()
            h.update(key=key.decode(), literal=va, entry=entry)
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
        w = dict(id=f"node115-fill-compact-{a:x}", component="orderbook", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} compact JSON Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO orderbook serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, four fill calls and decoded CFI, equal-size compiler symbol",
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
