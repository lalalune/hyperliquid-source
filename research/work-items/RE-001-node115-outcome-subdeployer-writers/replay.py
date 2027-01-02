"""RE-001 #3929. Complete SubDeployerAllow FDEs in the unassigned S3 residual."""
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
OWN, FALLIBLE = 0x53629d0, 0x5363610
HEX, GROW, RESERVE, MARKER = 0x64e4d08, 0x5963650, 0x5963a10, 0x57d0b20
TEXT = {0x924e5b: b"variant", 0x459fa4: b"user", 0x924e62: b"allowed"}
CALL = {0x57ce100: "write_map_len", 0x57ceba0: "write_array_len",
        0x57cf860: "write_str", 0x57cf5d0: "write_str", MARKER: "to_u8",
        GROW: "finish_grow", RESERVE: "do_reserve_and_handle",
        0x4d7cb00: "OutcomeTemplateAction", 0x4d7ca30: "OutcomeTemplateAction"}
CASES = [
    (OWN, 787, "owned", [0x4d7cb00, HEX, 0x57cf5d0, MARKER] + [RESERVE]*8,
     [(0x52f5c40, 0x52f5e9b, OWN)] + [(0x52f7840, x, OWN) for x in
                                      (0x52f792f, 0x52f7969, 0x52f7a6d, 0x52f7a9b)]),
    (FALLIBLE, 578, "fallible", [0x57ce100, 0x57ceba0, 0x924e5b, 0x57cf860,
      0x4d7ca30, 0x459fa4, 0x57cf860, HEX, 0x57cf860, 0x924e62, 0x57cf860, MARKER, GROW, RESERVE],
     [(0x52f5c40, x, FALLIBLE) for x in (0x52f5d2f, 0x52f5d69, 0x52f5e6d)]),
]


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
    if not ((HEX, 8, 0x2eabb50) in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())):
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
        for path in (out / "subdeployer").glob("replies.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and sym["st_info"]["type"] == "STT_FUNC":
                    defs[sym.name] = (path, obj, sym)
        name, = [k for k in defs if "replies..SubDeployerAllow$GT$9serialize" in k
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
            elif dest == HEX:
                if not (k == 9 and "to_hex_raw" in symbol):
                    raise AssertionError()
                field.update(pointee=0x2eabb50)
            else:
                if not (k == 4 and CALL[dest] in symbol and dest in fdes):
                    raise AssertionError()
                if CALL[dest] == "OutcomeTemplateAction":
                    _, other, helper = defs[symbol.removeprefix(".text.")]
                    m = fdes[dest]["end"]-dest
                    code = other.get_section(helper["st_shndx"])
                    if not (helper["st_size"] == m == len(code.data())):
                        raise AssertionError()
                    rels = other.get_section_by_name(".rela"+code.name)
                    sites = [r["r_offset"] for r in rels.iter_relocations()]
                    mask = {q+i for q in sites for i in range(4)}
                    if not (all(i in mask or x == y for i, (x, y) in
                               enumerate(zip(code.data(), read(dest, m), strict=True)))):
                        raise AssertionError()
                    field.update(helper_size=m, helper_offsets=sites)
                    print(hex(dest), m, "enum bytes agree outside", len(sites), "fields")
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
    print("1367 negatives rejected, no helper credit")
    return blob, dict(target_sha256=prior.SHA, records=rows)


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
        w = dict(id=f"node115-outcome-subdeployer-{a:x}", component="dex-registry", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"SubDeployerAllow {row['sink']} MessagePack Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO dex-registry serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, rmp-serde caller edges and decoded CFI, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/fp-dex-registry.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
