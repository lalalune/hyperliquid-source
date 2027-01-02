"""RE-001 #3929. ABCI metadata writer in the unassigned S3 residual."""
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
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
ROOT = 0x51ae110
STR, UINT, TIME, LAST, NONE = 0x57cf860, 0x57d00b0, 0x5307510, 0x520be60, 0x52f0080
TEXT = {0x4504e0: b"hardfork_version", 0x91f96f: b"initial_height", 0x91f97d: b"height",
        0x91f983: b"scheduled_freeze_height", 0x91f99a: b"consensus_time", 0x91f9a8: b"wall_clock_time"}
CALL = {0x57ce100: "write_map_len", 0x57ceba0: "write_array_len", STR: "write_str",
        UINT: "write_uint", TIME: "collect_str", NONE: "serialize_none", LAST: "serialize_field",
        0x5963650: "finish_grow", 0x5963a10: "do_reserve_and_handle", 0x63f0a50: "_Unwind_Resume"}
CASES = [
    (ROOT, 643, "AbciContextMeta$GT$9serialize",
     [0x57ce100, 0x57ceba0, 0x4504e0, STR, UINT, 0x91f96f, STR, UINT, 0x91f97d, STR, UINT,
      0x91f983, STR, UINT, NONE, 0x91f99a, STR, TIME, LAST]),
    (LAST, 114, "15serialize_field", [0x91f9a8, STR, TIME]),
    (NONE, 232, "14serialize_none", [0x5963650, 0x5963a10]),
    (TIME, 337, "10Serializer11collect_str",
     [0x64a46e0, 0x64e1158, 0x64e1160, STR, 0x64df4a0, 0x920602, 0x64a4728, 0x64a4710,
      0x64df6a0, 0x64df4a0, 0x63f0a50]),
]
EDGES = [(0x50de010, 0x50de152, ROOT), (0x50de010, 0x50de1d8, 0x51adf60),
         (0x5942b40, 0x5942b6f, 0x50de010)]


def frames(path, bounds):
    """Normalize only the row PC and whitespace in readelf interpreted CFI."""
    matches = []
    with subprocess.Popen(["readelf", "-wF", path], stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            if " FDE " not in line or "pc=" not in line:
                continue
            span = tuple(int(x, 16) for x in line.split("pc=")[1].split()[0].split(".."))
            if span not in bounds:
                continue
            rows = []
            for row in proc.stdout:
                fields = row.split()
                if not fields:
                    break
                if fields[0] != "LOC":
                    fields[0] = hex(int(fields[0], 16)-span[0])
                rows.append(" ".join(fields))
            matches.append((span, rows))
        if not (proc.wait() == 0):
            raise AssertionError()
    return matches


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
    dynamic = {addr: add for addr, info, add in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if info == 8}
    helpers = []
    bindings = {}
    for a, expected, selector, dests in CASES:
        fde = fdes[a]
        n = fde["end"] - a
        if not (n == expected):
            raise AssertionError()
        if not (fde["section"] == ".text" and bool(fde["lsda"]) == (a == TIME)):
            raise AssertionError()
        if a == ROOT:
            if not (ledger[a] == a+n):
                raise AssertionError()
        native = read(a, n)
        for parent, site, target in EDGES:
            ins, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == site]
            if not (ins.mnemonic == "call" and prior.target(ins) == target):
                raise AssertionError()
        for location, literal in TEXT.items():
            if not (read(location, len(literal)) == literal):
                raise AssertionError()
        defs = {}
        for path in (out / "solo").glob("replies.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and sym["st_info"]["type"] == "STT_FUNC":
                    defs[sym.name] = (path, obj, sym)
        name, = [k for k in defs if selector in k
                 and defs[k][2]["st_size"] == n]
        path, obj, sym = defs[name]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if not (len(raw) == n and sym["st_value"] == 0):
            raise AssertionError()
        bindings.setdefault(a, name)
        if not (bindings[a] == name):
            raise AssertionError()
        table = obj.get_section_by_name(".gcc_except_table."+name)
        if not (bool(table) == (a == TIME)):
            raise AssertionError()
        lsda = table.data() if table else b""
        native_lsda = read(fde["lsda"], len(lsda)) if lsda else b""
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
                data = obj.get_section(ref["st_shndx"])
                pos = ref["st_value"]
                if not (k == 2 and data.data()[pos:pos+len(TEXT[dest])] == TEXT[dest]):
                    raise AssertionError()
                field.update(section=data.name, literal=TEXT[dest].decode())
            elif k == 9:
                if not (dest in dynamic and ("fmt" in symbol or "sdallocx" in symbol or "unwrap_failed" in symbol)):
                    raise AssertionError()
                field.update(pointee=dynamic[dest])
            elif k == 2:
                if not (dest in {0x64a46e0, 0x920602, 0x64a4728, 0x64a4710}):
                    raise AssertionError()
            else:
                if not (k == 4 and CALL[dest] in symbol and (dest in fdes or dest == 0x63f0a50)):
                    raise AssertionError()
                if dest in (LAST, TIME, NONE):
                    bindings.setdefault(dest, symbol.removeprefix(".text."))
                    if not (bindings[dest] == symbol.removeprefix(".text.")):
                        raise AssertionError()
            fields.append(field)
        metrics = check(a, raw, fields, lsda, native, native_lsda)
        cfi = target_frames[a, a+n]
        local_frames = frames(path, {(0, n)})
        if not (len(cfi) > 1 and local_frames and all(rows_ == cfi for _, rows_ in local_frames)):
            raise AssertionError()
        print(hex(a), n, selector, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"],
              "fixed", len(cfi)-1, "CFI rows")
        if a != ROOT:
            helpers.append(dict(start=a, symbol=name, comparison=metrics, target_sha256=sha(native),
                                source_sha256=sha(raw), relocations=fields, cfi=cfi, lsda=lsda.hex()))
            continue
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
                         source_offset=len(blob), edges=EDGES, cfi=cfi))
        blob += raw
    print("644 negatives rejected, no helper credit")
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
        w = dict(id=f"node115-abci-meta-rmp-{a:x}", component="abci", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"ABCI context metadata MessagePack Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO abci serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, rmp-serde caller edges and decoded CFI, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/fp-abci.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
