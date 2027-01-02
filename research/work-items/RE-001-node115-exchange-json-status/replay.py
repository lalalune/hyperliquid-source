"""RE-001 #3929. Complete exchange reply FDEs in the unassigned S3 residual."""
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
ESC, RES, ENTRY = 0x50a3510, 0x5963a10, 0x5077210
PANIC, LOC, MSG = 0x64df730, 0x64a3ee8, 0x91f947
TWAP, CANCEL = 0x51833f0, 0x51837d0
HEX, TABLE, COPY, FAIL = 0x64e13e0, 0x64e13d8, 0x64df508, 0x64df498
LITERAL = {0x91f270: b"running", 0x91e477: b"twapId", 0x91f277: b"error",
           0x91f27c: b"success", MSG: b"internal error: entered unreachable code"}
CALL = {ESC: "format_escaped_str_contents", RES: "do_reserve_and_handle", ENTRY: "serialize_entry",
        0x5963650: "finish_grow"}
SLOT = {PANIC: ("panicking5panic", 0x1680e60), TABLE: ("ESCAPE", 0x946dcc), HEX: ("HEX_DIGITS", 0x946ecc),
        FAIL: ("handle_error", 0x141e264), COPY: ("memcpy", None)}
DESTS = {
    TWAP: [0x91f270, ESC, 0x91e477, ENTRY, 0x91f277, ESC, ESC]+[RES]*12+[MSG, LOC, PANIC, RES],
    CANCEL: [0x91f27c, ESC, 0x91f277, ESC, ESC]+[RES]*9,
    ESC: [TABLE, HEX, COPY, HEX, RES, RES, HEX, RES, COPY, RES],
    RES: [FAIL, 0x5963650, FAIL],
}
PATHS = {
    TWAP: [(0x5184090, 0x51840d1, 0x508eb30), (0x508eb30, 0x508ebea, TWAP)],
    CANCEL: [(0x5184170, 0x51841b1, 0x50686f0), (0x50686f0, 0x50687aa, CANCEL),
             (0x507b950, 0x507ba2c, CANCEL)],
}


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
    for path in (out / "status100").glob("replies.*.rcgu.o"):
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
            tag = "TwapStatus" if a == TWAP else "CancelStatus"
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
            if not (r["r_addend"] == -4 and raw[off:off+4] == bytes(4)):
                raise AssertionError()
            field = dict(offset=off, width=4, kind=k, addend=-4, destination=dest, symbol=ref.name)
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
                data = obj.get_section(ref["st_shndx"])
                pos = ref["st_value"]
                if not (k == 2):
                    raise AssertionError()
                field["section"] = data.name
                if dest == LOC:
                    local = data.data()[pos:pos+24]
                    _, length, line, column = struct.unpack("<QQII", local)
                    _, size, tl, tc = struct.unpack("<QQII", read(LOC, 24))
                    if not ((line, column) == (tl, tc) == (768, 42)):
                        raise AssertionError()
                    rr = obj.get_section_by_name(".rela"+data.name)
                    ptr, = [q for q in rr.iter_relocations() if q["r_offset"] == pos]
                    if not (ptr["r_info_type"] == 1):
                        raise AssertionError()
                    symbol = obj.get_section(rr["sh_link"]).get_symbol(ptr["r_info_sym"])
                    start = symbol["st_value"] + ptr["r_addend"]
                    filename = obj.get_section(symbol["st_shndx"]).data()[start:start+length]
                    if not (filename.endswith(b"serde_json-1.0.154/src/ser.rs")):
                        raise AssertionError()
                    if not (read(links[LOC], size).endswith(b"serde_json/src/ser.rs")):
                        raise AssertionError()
                    field.update(line=line, column=column, source="serde_json/src/ser.rs")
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
            if not (ins.mnemonic == ("jmp" if site in (0x508ebea, 0x50687aa) else "call")):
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
    local_entry = defs[bound[ENTRY]][2]["st_size"]
    if not (local_entry == 501 and fdes[ENTRY]["end"] - ENTRY == 492):
        raise AssertionError()
    print("serialize_entry", hex(ENTRY), "extent mismatch", local_entry, "vs 492")
    print(rejected, "mutations rejected, two status FDEs, no helper credit")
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
        w = dict(id=f"node115-exchange-status-{a:x}", component="exchange", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} compact JSON Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO exchange serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, status wrapper edges and decoded CFI, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/fp-exchange.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
