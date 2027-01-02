"""RE-001. Static pretty-JSON writer comparison for Linux node 115."""
import csv
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-runtime-config-rmp")
from replay import frames, sha, prior, fde_extents, check, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
START, END = 0x51ae690, 0x51ae8fc
KEY, TIME, HEX, FLAG, FINISH, GROW = 0x510d230, 0x4fcd720, 0x4e1c140, 0x5072220, 0x520a2f0, 0x5963a10
CALL = {KEY: "serialize_key", TIME: "collect_str", HEX: "serialize_raw", FLAG: "serialize_entry",
        FINISH: "3end", GROW: "do_reserve_and_handle", 0x5c54800: "Error6syntax",
        0x1680e60: "panicking5panic", 0x1681da0: "panic_const_add_overflow"}
GOT = {0x64e0b08: 0x5c54800, 0x64df730: 0x1680e60, 0x64df520: 0x1681da0}
TEXT = {0x91f9b7: b"seen_time", 0x91f9c0: b"binary_hash", 0x91f9cb: b"socially_verified",
        0x91f9dc: b"quorum_verified", 0x91c251: b"internal error: entered unreachable code"}
LOC = {0x64a1eb8: (664, 42), 0x64a3b90: (2022, 9)}
DEST = [0x91f9b7, KEY, TIME, 0x91f9c0, KEY, HEX, 0x91f9cb, FLAG, 0x91f9dc, FLAG, FINISH,
        0x64e0b08, 0x91c251, 0x64a1eb8, 0x64df730, GROW, GROW, GROW, 0x64a3b90, 0x64df520]
EDGES = [(0x5a35f50, 0x5a36408, 0x50dee20), (0x50dee20, 0x50def62, 0x51ae3a0),
         (0x50dee20, 0x50defe8, START)]


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    print("Linux AMD64 node #115", prior.SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    dyn = {a: d for a, t, d in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    with open("research/work-items/RE-001-node115-fde-residual-ledger-s3/residual.tsv") as ledger:
        row, = [r for r in csv.DictReader(ledger, delimiter="\t") if int(r["start_va"], 16) == START]
        if not (not row["same_neighbour_attribution_inference"] and int(row["end_va"], 16) == END):
            raise AssertionError()
    fde = fdes[START]
    if not (fde["end"] == END and fde["section"] == ".text" and not fde["lsda"]):
        raise AssertionError()
    native = read(START, END-START)
    for parent, site, dest in EDGES:
        ins, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == site]
        if not (ins.mnemonic == "call" and prior.target(ins) == dest):
            raise AssertionError()

    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    defs = {}
    for path in (out / "json").glob("replies.*.rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_size"] and sym.name:
                defs[sym.name] = path, obj, sym

    def section(obj, ref):
        if ref["st_shndx"] == "SHN_UNDEF":
            _, obj, ref = defs[ref.name]
        if not (ref["st_value"] == 0):
            raise AssertionError()
        return obj, obj.get_section(ref["st_shndx"])

    name, = [s for s in defs if "VisorTimeLock$GT$9serialize" in s]
    path, obj, sym = defs[name]
    if not (sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] == END-START):
        raise AssertionError()
    _, sec = section(obj, sym)
    raw = sec.data()
    if not (len(raw) == END-START and obj.get_section_by_name(".gcc_except_table."+name) is None):
        raise AssertionError()
    rel = obj.get_section_by_name(".rela"+sec.name)
    fields, helpers = [], {}
    for r, dest in zip(rel.iter_relocations(), DEST, strict=True):
        ref = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        k, off = r["r_info_type"], r["r_offset"]
        if not (r["r_addend"] == -4 and raw[off:off+4] == bytes(4)):
            raise AssertionError()
        owner, data = section(obj, ref)
        symbol = ref.name or data.name
        field = dict(offset=off, width=4, kind=k, addend=-4, destination=dest, symbol=symbol)
        if dest in TEXT:
            if not (k == 2 and data.data() == read(dest, len(TEXT[dest])) == TEXT[dest]):
                raise AssertionError()
            field.update(literal=TEXT[dest].decode())
        elif dest in LOC:
            if not (k == 2 and dyn[dest] == 0x449ad3):
                raise AssertionError()
            zero, length, line, col = struct.unpack("<QQII", data.data())
            if not (zero == 0 and (line, col) == LOC[dest]):
                raise AssertionError()
            if not (struct.unpack("<QII", read(dest+8, 16)) == (59, line, col)):
                raise AssertionError()
            refs = owner.get_section_by_name(".rela"+data.name)
            site, = refs.iter_relocations()
            if not ((site["r_offset"], site["r_info_type"], site["r_addend"]) == (0, 1, 0)):
                raise AssertionError()
            file_ref = owner.get_section(refs["sh_link"]).get_symbol(site["r_info_sym"])
            if file_ref["st_shndx"] == "SHN_UNDEF":
                _, owner, file_ref = defs[file_ref.name]
            offset = file_ref["st_value"]
            source = owner.get_section(file_ref["st_shndx"])
            if not (source.data()[offset:offset+length].endswith(b"serde_json-1.0.154/src/ser.rs")):
                raise AssertionError()
            if not (read(dyn[dest], 59).endswith(b"serde_json/src/ser.rs")):
                raise AssertionError()
            field.update(line=line, column=col, path_va=dyn[dest])
        else:
            a = GOT.get(dest, dest)
            if dest in GOT:
                if not (k == 9 and dyn[dest] == a):
                    raise AssertionError()
                field.update(pointee=a)
            else:
                if not (k == 4):
                    raise AssertionError()
            if not (CALL[a] in symbol):
                raise AssertionError()
            if a not in helpers:
                code = data.data()
                target = read(a, fdes[a]["end"]-a)
                h = dict(start=a, name=CALL[a], source_size=len(code), target_size=len(target),
                         source_sha256=sha(code), target_sha256=sha(target))
                if a == TIME:
                    if not ((len(code), len(target)) == (306, 316)):
                        raise AssertionError()
                else:
                    rr = owner.get_section_by_name(".rela"+data.name)
                    slots = [q["r_offset"] for q in rr.iter_relocations()]
                    if not (all(q["r_info_type"] in (2, 4, 9) for q in rr.iter_relocations())):
                        raise AssertionError()
                    mask = {o+i for o in slots for i in range(4)}
                    if not (all(i in mask or x == y for i, (x, y) in enumerate(zip(code, target, strict=True)))):
                        raise AssertionError()
                    h.update(offsets=slots, fixed=len(code)-len(mask))
                helpers[a] = h
                print(hex(a), CALL[a], len(code), len(target), h.get("fixed", "extent mismatch"))
        fields.append(field)

    metrics = check(START, raw, fields, b"", native, b"")
    cfi = dict(frames(prior.NODE, {(START, END)}))[START, END]
    local = frames(path, {(0, len(raw))})
    if not (len(cfi) > 1 and local and all(rows == cfi for _, rows in local)):
        raise AssertionError()
    print(hex(START), len(raw), metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"],
          "fixed", len(cfi)-1, "CFI rows")
    for i in range(len(native)+1):
        bad = bytearray(native)
        if i == len(native):
            bad.pop()
        else:
            bad[i] ^= 1
        try:
            check(START, raw, fields, b"", bad, b"")
        except AssertionError as e:
            if not (str(e) in ("instruction", "destination", "extent")):
                raise AssertionError()
        else:
            raise AssertionError("accepted negative")
    print("621 negatives rejected, no helper credit")
    return raw, dict(target_sha256=prior.SHA, start=START, end=END, fde=fde["fde"], symbol=name,
                     relocations=fields, edges=EDGES, cfi=cfi, helpers=list(helpers.values()),
                     source_body_sha256=sha(raw), target_body_sha256=sha(native), comparison=metrics)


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
    w = dict(id="node115-time-lock-json-51ae690", component="node-runtime", target="node115",
             start=START, end=END, target_body_sha256=doc["target_body_sha256"],
             label="VisorTimeLock pretty JSON Serialize (0x51ae690)",
             evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO node-runtime serializer probe",
             source=dict(path=str(BIN), encoding="binary", length=len(raw), offset=0, body_sha256=sha(raw)),
             boundary_basis="Complete #115 FDE, time lock wrapper call, matching compiler symbol and decoded CFI",
             relocations=dict(path=str(DOC), pointer=["relocations"]))
    reg = load()
    hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < END and START < v["end"]]
    if mode == "--register":
        if not (not hits or hits == [w]):
            raise AssertionError()
        upsert_windows([w], shard="research/byte-windows/fp-node-runtime.json", evidence=pins)
    else:
        if not (hits == [w] and pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
