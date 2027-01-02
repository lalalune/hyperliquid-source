"""RE-001 #3929. Latest stream values FDEs in the unassigned S3 residual."""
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
RATE, PX = 0x5a02460, 0x5a02860
STR, RESERVE = 0x57cf860, 0x5963a10
TEXT = {0x93a3e7: b"t", 0x459f78: b"Time", 0x93a3f0: b"v", 0x916b92: b"risk_free_rate",
        0x93e7cc: b"oracle", 0x91e900: b"ror", 0x91b78c: b"ktm"}
CALL = {0x57ce100: "write_map_len", 0x57ceba0: "write_array_len", STR: "write_str",
        0x52fd6d0: "5timed", 0x52f9680: "5timed", 0x4e380c0: "write_f64",
        RESERVE: "do_reserve_and_handle", 0x57cfd20: "write_uint"}
CASES = [
    (RATE, 320, "risk-free rate",
     [0x57ce100, 0x57ceba0, 0x93a3e7, STR, 0x459f78, 0x52fd6d0, 0x93a3f0, STR, 0x4e380c0],
     [(0x4d7d8b0, 0x4d7d944, 0x5a03320), (0x5a03320, 0x5a0348f, 0x52888f0),
      (0x52888f0, 0x5288c9a, RATE)]),
    (PX, 507, "reference oracle price",
     [0x459f78, 0x52f9680, 0x57cfd20] + [RESERVE]*5,
     [(0x5aec940, 0x5aecc22, 0x5180a30), (0x5180a30, 0x5180b5e, 0x50bba10),
      (0x50bba10, 0x50bbb78, 0x528e010), (0x528e010, 0x528e26e, 0x5315f60),
      (0x5315f60, 0x5316098, 0x5a02f70), (0x5a02f70, 0x5a030c0, 0x52e64d0),
      (0x52e64d0, 0x52e664b, 0x53185b0), (0x52e64d0, 0x52e66e5, 0x53185b0),
      (0x53185b0, 0x53186e8, PX)])]
KEYS = [(0x4d7d8b0, 0x4d7d921, 0x916b92), (0x5a03320, 0x5a03397, 0x93a3f0),
        (0x5aec940, 0x5aecbf5, 0x93e7cc), (0x5180a30, 0x5180b34, 0x91e900),
        (0x50bba10, 0x50bba97, 0x91b78c)]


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
    for parent, site, dest in KEYS:
        ins, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == site]
        if not (ins.mnemonic == "lea" and site + ins.size + ins.disp == dest):
            raise AssertionError()
    for a, expected, sink, dests, edges in CASES:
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
        for path in (out / "rates").glob("replies.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and sym["st_info"]["type"] == "STT_FUNC":
                    defs[sym.name] = (path, obj, sym)
        name, = [k for k in defs if "replies..TimeValue" in k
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
                data = obj.get_section(ref["st_shndx"])
                pos = ref["st_value"]
                if not (k == 2 and data.data()[pos:pos+len(TEXT[dest])] == TEXT[dest]):
                    raise AssertionError()
                field.update(section=data.name, literal=TEXT[dest].decode())
            else:
                if not (k == 4 and CALL[dest] in symbol and dest in fdes):
                    raise AssertionError()
                if CALL[dest] == "5timed":
                    _, other, helper = defs[symbol.removeprefix(".text.")]
                    code = other.get_section(helper["st_shndx"]).data()
                    m = fdes[dest]["end"] - dest
                    field.update(helper_length=len(code), target_length=m, helper_sha256=sha(code),
                                 target_helper_sha256=sha(read(dest, m)))
                    print(hex(dest), "time helper lengths", len(code), m)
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
    print("829 negatives rejected, no helper credit")
    return blob, dict(target_sha256=prior.SHA, records=rows, key_sites=KEYS)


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
        w = dict(id=f"node115-stream-latest-{a:x}", component="abci" if a == RATE else "risk", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"Latest {row['sink']} MessagePack Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO latest-value serializer probe",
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
