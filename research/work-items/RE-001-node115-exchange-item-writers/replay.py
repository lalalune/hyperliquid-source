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
OWNED, JSON = 0x5189320, 0x51899c0
PANIC, LOC1, LOC2, MSG = 0x64df730, 0x64a3ed0, 0x64a3ee8, 0x91f947
RES, ESC, ENTRY = 0x5963a10, 0x50a3510, 0x5077210
TWAP, ORDER = 0x5183a40, 0x5188f20
JUMP, QTY, CLOID = 0x91d214, 0x526ff60, 0x526ebb0
MAP, ARR, STR, UINT = 0x57ce100, 0x57ceba0, 0x57cf860, 0x57d00b0
CALL = {QTY: "serialize_field", CLOID: "serialize_field",
        MAP: "write_map_len", ARR: "write_array_len", STR: "write_str", UINT: "write_uint"}
CALL.update({RES: "do_reserve_and_handle", ESC: "format_escaped_str_contents", ENTRY: "serialize_entry",
             0x507efc0: "serialize_entry", 0x507edc0: "serialize_entry", 0x5241910: "serialize_field",
             0x5241950: "3end", 0x57cdfd0: "write_map_len", 0x57cf5d0: "write_str", 0x57cee80: "write_array_len",
             0x57cfd20: "write_uint", 0x5271d10: "serialize_field", 0x5270a00: "serialize_field"})
LITERAL = {MSG: b"internal error: entered unreachable code",
           0x459590: b"statuses", 0x91f2d1: b"filled", 0x91f2ea: b"waitingForFill",
           0x91f2f8: b"waitingForTrigger", 0x91f2e3: b"resting", 0x91f2d7: b"totalSz",
           0x91f2de: b"avgPx", 0x91e438: b"oid", 0x91e452: b"cloid",
           0x91f283: b"status", 0x91f270: b"running", 0x91f277: b"error", 0x91e477: b"twapId",
           0x916315: b"twapOrder", 0x45a158: b"data"}
TWAP_REFS = [MAP, ARR, 0x91f283, STR, MAP, 0x91f270, STR, MAP, MAP, 0x91f277, STR, STR, ARR, 0x91e477, STR, UINT]
ORDER_REFS = [JUMP, MAP, 0x91f2d1, STR, MAP, MAP, 0x91f277, STR, STR, 0x91f2ea,
              STR, 0x91f2f8, STR, MAP, 0x91f2e3, STR, MAP, ARR, 0x91f2d7, QTY,
              0x91f2de, QTY, 0x91e438, STR, UINT, 0x91e452, CLOID, ARR, 0x91e438,
              STR, UINT, 0x91e452, CLOID]
ORDER_EDGES = [(0x518a280, 0x518a2f1, "lea", 0x459590), (0x518a280, 0x518a314, "call", 0x52e32a0),
               (0x52e32a0, 0x52e3367, "call", ORDER), (0x52e32a0, 0x52e3399, "call", ORDER),
               (0x52e32a0, 0x52e349d, "call", ORDER)]
TWAP_EDGES = [(0x4d8fcd0, 0x4d9010a, "lea", 0x916315), (0x4d8fcd0, 0x4d90119, "call", STR),
         (0x4d8fcd0, 0x4d90135, "call", 0x4e0c240), (0x4e0c240, 0x4e0c251, "lea", 0x45a158),
         (0x4e0c240, 0x4e0c263, "call", STR), (0x4e0c240, 0x4e0c27c, "jmp", TWAP)]


OWNED_REFS = [0x91d228, 0x57cdfd0, 0x57cf5d0, 0x91f2f8, 0x57cdfd0, 0x57cee80,
              0x91f2d7, 0x5271d10, 0x91f2de, 0x5271d10, 0x91e438, 0x57cf5d0, 0x57cfd20,
              0x91e452, 0x5270a00, 0x57cee80, 0x57cfd20, 0x91e452, 0x5270a00] + [RES]*15
JSON_REFS = [0x91d23c, 0x91f2d1, ESC, 0x91f2d7, 0x507efc0, 0x91f2de, 0x507efc0, 0x91e438,
             ENTRY, 0x5241910, 0x5241950, 0x91f277, ESC, ESC, 0x91f2ea, 0x91f2f8, ESC,
             0x91f2e3, ESC, 0x91e438, ENTRY, 0x91e452, 0x507edc0] + [RES]*20 + [
             MSG, LOC1, PANIC, MSG, LOC2, PANIC, RES]
OWNED_EDGES = [(0x518a130, 0x518a1bf, "call", 0x52b4250), (0x52b4250, 0x52b4317, "call", OWNED),
               (0x52b4250, 0x52b4349, "call", OWNED), (0x52e32a0, 0x52e34cb, "call", OWNED)]
JSON_EDGES = [(0x518a360, 0x518a392, "lea", 0x459590), (0x518a360, 0x518a3a1, "call", 0x5094fe0),
              (0x5094fe0, 0x50950bc, "call", JSON), (0x5094fe0, 0x5095106, "call", JSON),
              (0x5241910, 0x5241918, "lea", 0x91e452), (0x5241910, 0x5241924, "jmp", 0x507edc0)]


AMOUNT, IDENTIFIER = 0x5271d10, 0x5270a00
FORMAT, HEX, FREE, UNWIND = 0x64e5bd8, 0x64e4d08, 0x64df4a0, 0x63f0a50
SLOTS = {FORMAT: ("format_amount", 0x44a61d0), HEX: ("to_hex_raw", 0x2eabb50),
         FREE: ("_rjem_sdallocx", 0x635de30), PANIC: ("panicking5panic", 0x1680e60)}
AMOUNT_REFS = [0x57cf5d0, FORMAT, 0x57cf5d0, FORMAT, 0x57cf5d0, FREE, FREE, UNWIND]
ID_REFS = [0x57cf5d0, HEX, 0x57cf5d0, RES]
AMOUNT_EDGES = [(OWNED, site, "call", AMOUNT) for site in (0x51895e3, 0x518960a)]
ID_EDGES = [(OWNED, site, "call", IDENTIFIER) for site in (0x518967e, 0x5189738)]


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

    dyn = elf.get_section_by_name(".rela.dyn")
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", dyn.data()) if k == 8}
    plt = elf.get_section_by_name(".rela.plt")
    names = elf.get_section(plt["sh_link"])
    slot = prior.target(prior.insns(read(UNWIND, 6), UNWIND)[0])
    if not ([names.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
            if r["r_offset"] == slot] == ["_Unwind_Resume"]):
        raise AssertionError()
    blob, rows, helpers = b"", [], {}
    frames_by_span = dict(frames(prior.NODE, {(a, fdes[a]["end"]) for a in (TWAP, ORDER, OWNED, JSON, AMOUNT, IDENTIFIER)}))
    for a, tag, dests, edges, flag_pos in [(TWAP, "TwapOrder", TWAP_REFS, TWAP_EDGES, 32),
                                           (ORDER, "OrderStatus", ORDER_REFS, ORDER_EDGES, 130),
                                           (OWNED, "OrderStatus", OWNED_REFS, OWNED_EDGES, None),
                                           (JSON, "OrderStatus", JSON_REFS, JSON_EDGES, None),
                                           (AMOUNT, "quantity", AMOUNT_REFS, AMOUNT_EDGES, None),
                                           (IDENTIFIER, "cloid", ID_REFS, ID_EDGES, None)]:
        raw, item = compare_one(a, tag, dests, edges, flag_pos, fdes, ledger, read,
                                out, helpers, frames_by_span, links)
        codec = {AMOUNT: "owned MessagePack", IDENTIFIER: "owned MessagePack",
                 OWNED: "owned MessagePack", JSON: "compact JSON"}.get(a, "borrowed MessagePack")
        item.update(tag=tag, codec=codec, source_offset=len(blob))
        blob += raw
        rows.append(item)
    if not (helpers[hex(QTY)][0] != helpers[hex(CLOID)][0]):
        raise AssertionError()
    for a, (name, local, linked) in helpers.items():
        print(a, CALL[int(a, 16)], local, "local vs", linked, "linked")
    return blob, dict(target_sha256=prior.SHA, records=rows, helpers=helpers)


def compare_one(a, tag, dests, edges, flag_pos, fdes, ledger, read, out, helpers, frames_by_span, links):
    fde = fdes[a]
    n = fde["end"] - a
    if not (n == {TWAP: 478, ORDER: 1010, OWNED: 1687, JSON: 1904, AMOUNT: 276, IDENTIFIER: 230}[a]):
        raise AssertionError()
    if not (fde["end"] == a+n and fde["section"] == ".text" and bool(fde["lsda"]) == (a == AMOUNT) and ledger[a] == a+n):
        raise AssertionError()
    native = read(a, n)
    for parent, site, op, target in edges:
        ins, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == site]
        if not (ins.mnemonic == op and prior.target(ins) == target):
            raise AssertionError()
        if op == "lea":
            if not (read(target, len(LITERAL[target])) == LITERAL[target]):
                raise AssertionError()
    variants, defs = {}, {}
    profile = "borrowed" if flag_pos else "standard"
    for path in (out / profile).glob("replies.*.rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not sym["st_size"] or not sym.name:
                continue
            defs[sym.name] = (obj, sym)
            if a in (AMOUNT, IDENTIFIER):
                if sym.name != helpers[hex(a)][0]:
                    continue
                if not ("rmp_serde" in sym.name and "SerializeStructVariant$GT$15serialize_field" in sym.name):
                    raise AssertionError()
            elif "replies.."+tag+"$GT$9serialize17" not in sym.name or sym["st_size"] != n:
                continue
            sec = obj.get_section(sym["st_shndx"])
            raw = sec.data()
            if not (len(raw) == n and sym["st_value"] == 0):
                raise AssertionError()
            key = raw[flag_pos] if flag_pos else 11
            if not (key not in variants):
                raise AssertionError()
            if flag_pos:
                if not (raw[flag_pos-2] == 0x80 and raw[flag_pos+1] == 0):
                    raise AssertionError()
            variants[key] = (path, obj, sym, raw, obj.get_section_by_name(".rela"+sec.name))
    if not (set(variants) == ({11, 27} if flag_pos else {11})):
        raise AssertionError()
    path, obj, sym, raw, rel = variants[11]
    exception = obj.get_section_by_name(".gcc_except_table."+sym.name)
    table_bytes = linked_table = b""
    if a == AMOUNT:
        table_bytes = exception.data()
        if not (len(table_bytes) == 28):
            raise AssertionError()
        linked_table = read(fde["lsda"], 28)
        print(hex(a), "LSDA", hex(fde["lsda"]), table_bytes.hex())
    else:
        if not (exception is None):
            raise AssertionError()
    fields = []
    for r, dest in zip(rel.iter_relocations(), dests, strict=True):
        ref = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        k, off = r["r_info_type"], r["r_offset"]
        if not (r["r_addend"] == -4 and raw[off:off+4] == bytes(4)):
            raise AssertionError()
        field = dict(offset=off, width=4, kind=k, addend=-4, destination=dest, symbol=ref.name)
        if dest in CALL:
            name = ref.name
            if not name:
                field["section"] = obj.get_section(ref["st_shndx"]).name
                name, = [key for key, (provider, func) in defs.items()
                         if provider is obj and func["st_shndx"] == ref["st_shndx"]
                         and func["st_info"]["type"] == "STT_FUNC" and func["st_value"] == 0]
                field["function"] = name
            if not (k == 4 and CALL[dest] in name):
                raise AssertionError()
            pair = [name, defs[name][1]["st_size"], fdes[dest]["end"]-dest]
            if not (helpers.setdefault(hex(dest), pair) == pair):
                raise AssertionError()
        elif dest in (JUMP, 0x91d228, 0x91d23c):
            table = obj.get_section(ref["st_shndx"])
            if not (k == 2 and ref["st_value"] == 0 and table.data() == bytes(20)):
                raise AssertionError()
            rr = obj.get_section_by_name(".rela"+table.name)
            offsets = []
            for i, rj in enumerate(rr.iter_relocations()):
                rsym = obj.get_section(rr["sh_link"]).get_symbol(rj["r_info_sym"])
                if not (rsym["st_shndx"] == sym["st_shndx"] and rj["r_info_type"] == 2):
                    raise AssertionError()
                if not (rj["r_offset"] == 4*i):
                    raise AssertionError()
                offsets.append(rsym["st_value"] + rj["r_addend"] - 4*i)
            if not (offsets == [dest+w-a for w in struct.unpack("<5i", read(dest, 20))]):
                raise AssertionError()
            if not (set(offsets) <= {i.address-a for i in prior.insns(native, a)}):
                raise AssertionError()
            if not (len(set(offsets)) == 5):
                raise AssertionError()
            print("order jump table offsets", offsets)
            field.update(section=table.name, case_offsets=offsets)
        elif dest == UNWIND:
            if not (k == 4 and ref.name == "_Unwind_Resume"):
                raise AssertionError()
        elif dest in SLOTS:
            role, expected = SLOTS[dest]
            if not (k == 9 and role in ref.name and links[dest] == expected):
                raise AssertionError()
            field["resolved"] = links[dest]
        else:
            if not (k == 2):
                raise AssertionError()
            provider, data_sym = (obj, ref) if ref["st_shndx"] != "SHN_UNDEF" else defs[ref.name]
            data = provider.get_section(data_sym["st_shndx"])
            field["section"] = data.name
            pos = data_sym["st_value"]
            if dest in (LOC1, LOC2):
                local = data.data()[pos:pos+24]
                _, length, line, column = struct.unpack("<QQII", local)
                _, size, tl, tc = struct.unpack("<QQII", read(dest, 24))
                if not ((line, column) == (tl, tc) == (747 if dest == LOC1 else 768, 42)):
                    raise AssertionError()
                rr = provider.get_section_by_name(".rela"+data.name)
                ptr, = [q for q in rr.iter_relocations() if q["r_offset"] == pos]
                if not (ptr["r_info_type"] == 1):
                    raise AssertionError()
                symbol = provider.get_section(rr["sh_link"]).get_symbol(ptr["r_info_sym"])
                start = symbol["st_value"] + ptr["r_addend"]
                filename = provider.get_section(symbol["st_shndx"]).data()[start:start+length]
                if not (filename.endswith(b"serde_json-1.0.154/src/ser.rs")):
                    raise AssertionError()
                if not (read(links[dest], size).endswith(b"serde_json/src/ser.rs")):
                    raise AssertionError()
                field.update(line=line, column=column, source="serde_json/src/ser.rs")
            else:
                literal = LITERAL[dest]
                if not (data.data()[pos:pos+len(literal)] == literal == read(dest, len(literal))):
                    raise AssertionError()
                field["literal"] = literal.decode()
        fields.append(field)
    metrics = check(a, raw, fields, table_bytes, native, linked_table)
    print(hex(a), n, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"], "fixed")
    cfi = frames_by_span[a, a+n]
    local_frames = frames(path, {(0, n)})
    if not (len(cfi) > 1 and local_frames and all(rows == cfi for _, rows in local_frames)):
        raise AssertionError()
    print(len(cfi)-1, "equal CFI rows")
    diff = []
    if flag_pos:
        owned, other = variants[27][3:]
        if not ([r["r_offset"] for r in other.iter_relocations()] == [f["offset"] for f in fields]):
            raise AssertionError()
        diff = [i for i in range(n) if raw[i] != owned[i]]
        print("owned flag differences", diff)
        if not (len(diff) == 4 and all((raw[i], owned[i]) == (11, 27) for i in diff)):
            raise AssertionError()
    negatives = n+1+bool(flag_pos)
    for i in range(negatives):
        bad = bytearray(native)
        probe = raw
        if i == n+1:
            probe = owned
        elif i == n:
            bad.pop()
        else:
            bad[i] ^= 1
        try:
            check(a, probe, fields, table_bytes, bad, linked_table)
        except AssertionError as e:
            if not (str(e) in ("instruction", "destination", "extent")):
                raise AssertionError()
        else:
            raise AssertionError("accepted negative")
    for i in range(len(linked_table)):
        altered = bytearray(linked_table)
        altered[i] ^= 1
        try:
            check(a, raw, fields, table_bytes, native, altered)
        except AssertionError as e:
            if not (str(e) == "exception table"):
                raise AssertionError()
        else:
            raise AssertionError("accepted LSDA mutation")
    print(negatives+len(linked_table), "negatives rejected")
    item = dict(start=a, end=a+n, fde=fde["fde"], symbol=sym.name, relocations=fields,
                source_body_sha256=sha(raw), target_body_sha256=sha(native), comparison=metrics,
                edges=edges, cfi=cfi, owned_differences=diff, lsda=fde["lsda"], lsda_hex=table_bytes.hex())
    return raw, item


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
        w = dict(id=f"node115-exchange-item-{a:x}", component="exchange", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} {row['codec']} Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO exchange serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, exchange reply edges and decoded CFI, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        if a in (AMOUNT, IDENTIFIER):
            w.update(component="foundation", dependency="vendored-crates",
                     label=f"rmp-serde SerializeStructVariant::serialize_field for {row['tag']} ({a:#x})",
                     source_kind="Rust rmp-serde 1.3.0 generic from locked offline dependencies")
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows[4:], shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
        upsert_windows(windows[:4], shard="research/byte-windows/fp-exchange.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
