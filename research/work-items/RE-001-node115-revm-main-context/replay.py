"""RE-001 static comparison of #115 default context and its cleanup edges."""
import csv
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE.parent / "RE-001-node115-genesis-account-cleanup"))
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
MAIN, TX, ACCESS, JOURNAL = 0x5be7910, 0x5be7570, 0x5be76c0, 0x5be7360
CLONE, UNIQUE, DROP, ARC = 0x5bdffa0, 0x5bdffc0, 0x5bdff90, 0x5be3ec0
VT, DEBUG, LOCATION = 0x64bf1c0, 0x64bf1e8, 0x64bf208
FREE, RESUME, MEMCPY, GAS_ARC = 0x64df4a0, 0x63f0a50, 0x64df508, 0x64e6cd8
GOT = {
    FREE: ("_rjem_sdallocx", 0x635de30), GAS_ARC: ("9drop_slow", ARC),
    0x64e96d8: ("GasParams8new_spec", 0x5be0aa0), 0x64dfb18: ("TxEnvBuilder5build", 0x5bdfa50),
    0x64df480: ("_rjem_malloc", 0x6355830), 0x64df6a0: ("unwrap_failed", 0x1680c30),
    0x64df490: ("handle_alloc_error", 0x141e251), 0x64df498: ("handle_error", 0x141e264),
    0x64df4c0: ("panic_in_cleanup", 0x1680cab),
}
# Length, exception table length, destinations in object relocation order.
CASES = {
    MAIN: (1263, 64, [0x64e96d8, 0x5be65f0, VT, 0x64dfb18, 0x452990, MEMCPY, 0x64df480,
                     0x64df480, MEMCPY, 0x457d20, 0x457d30, 0x941db8, DEBUG, LOCATION,
                     0x64df6a0, 0x64df490, 0x64df498, FREE, GAS_ARC, TX, JOURNAL,
                     GAS_ARC, RESUME, 0x64df4c0]),
    TX: (329, 16, [FREE, FREE, FREE, FREE, ACCESS, RESUME, FREE, FREE, RESUME]),
    ARC: (30, 0, [FREE]), CLONE: (30, 0, [VT]), UNIQUE: (3, 0, []), DROP: (1, 0, []),
    ACCESS: (128, 0, [FREE, FREE]),
    JOURNAL: (521, 44, [0x5be7f90, 0x5be7e90, FREE, FREE, FREE, FREE, FREE, 0x5be8180,
                       FREE, 0x5be7e90, 0x5be7740, 0x64df4c0, 0x5be7120, FREE, FREE,
                       0x5be7830, FREE, RESUME, 0x64df4c0]),
}
LABELS = {MAIN: "revm_handler::MainContext::mainnet for Context"}


def caller(read, fdes, links):
    site = 0x29a12c6
    if not (fdes[0x29a1290]["end"] == 0x29a5fca):
        raise AssertionError()
    if not (read(site-8, 10) == bytes.fromhex("488dbc24100b0000ff15")):
        raise AssertionError()
    slot = site+6+struct.unpack("<i", read(site+2, 4))[0]
    if not (slot == 0x64e6cd0 and links[slot] == MAIN):
        raise AssertionError()
    if not (read(0x5be792e, 5) == bytes.fromhex("c64424700d")):
        raise AssertionError()
    if not (read(0x5be7ce0, 12) == bytes.fromhex("0f104424680f118360020000")):
        raise AssertionError()
    if not (read(0x29a12e1, 8) == bytes.fromhex("0fb6ac24780d0000")):
        raise AssertionError()
    if not (0xd78-0xb10 == 0x260+0x70-0x68 == 0x268):
        raise AssertionError()
    if not (read(TX+27, 3) == bytes.fromhex("ff5020")):
        raise AssertionError()
    return dict(call=site, slot=slot, destination=MAIN, bytes=read(site-8, 14).hex(),
                argument="rsp+0xb10", spec_offset=0x268, value=13)


def data_reference(obj, sym, base, read, links, definitions, matched):
    if sym["st_shndx"] == "SHN_UNDEF":
        obj, sym = definitions[sym.name]
    sec = obj.get_section(sym["st_shndx"])
    n = {VT: 40, DEBUG: 32, LOCATION: 24, 0x941db8: 43, 0x457d20: 32, 0x452990: 16}[base]
    if not (sym["st_size"] == n or (base == 0x452990 and not sym["st_size"])):
        raise AssertionError()
    raw = sec.data()[sym["st_value"]:][:n]
    target = read(base, n)
    if base == LOCATION:
        if not (raw[:8] == target[:8] == bytes(8)):
            raise AssertionError()
        if not (raw[16:] == target[16:] == struct.pack("<II", 93, 33)):
            raise AssertionError()
        if not (int.from_bytes(target[8:16], "little") == 60):
            raise AssertionError()
    else:
        if not (raw == target):
            raise AssertionError()
    refs = {VT: [(0, "static_clone", CLONE), (8, "static_to_vec", 0x161be20),
                 (16, "static_to_mut", 0x161bd80), (24, "static_is_unique", UNIQUE),
                 (32, "static_drop", DROP)],
            DEBUG: [(24, "TxEnvBuildError", 0x5bdffd0)],
            LOCATION: [(0, "anon.", 0x44732e)]}.get(base, [])
    rel = obj.get_section_by_name(".rela"+sec.name)
    children = []
    for r, (off, hint, dest) in zip(rel.iter_relocations() if rel else [], refs, strict=True):
        if not ((r["r_offset"], r["r_info_type"], r["r_addend"]) == (off, 1, 0)):
            raise AssertionError()
        s = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        if not (hint in s.name and links[base+off] == dest):
            raise AssertionError()
        if dest in CASES:
            matched[dest] = definitions[s.name]
        if base == LOCATION:
            file_obj, file_sym = definitions[s.name]
            path = file_obj.get_section(file_sym["st_shndx"]).data()[file_sym["st_value"]:][:file_sym["st_size"]]
            if not (path.rstrip(b"\0").endswith(b"revm-context-41.0.0/src/tx.rs")):
                raise AssertionError()
            if not (read(dest, 60).endswith(b"/revm-context/src/tx.rs")):
                raise AssertionError()
        children.append(dict(offset=off, name=s.name, destination=dest))
    return dict(start=base, target=target.hex(), source=raw.hex() if base != LOCATION else raw[16:].hex(),
                references=children)


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8}
    print("Linux AMD64 node #115", prior.SHA)
    plt = elf.get_section_by_name(".rela.plt")
    names = elf.get_section(plt["sh_link"])
    slot = prior.target(prior.insns(read(RESUME, 6), RESUME)[0])
    if not ([names.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
            if r["r_offset"] == slot] == ["_Unwind_Resume"]):
        raise AssertionError()
    with (HERE.parent / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16)
                  for r in csv.DictReader(f, delimiter="\t") if not r["same_neighbour_attribution_inference"]}
    if not (all(ledger[a] == a+CASES[a][0] for a in LABELS)):
        raise AssertionError()
    if not (fdes[MAIN]["lsda"] == 0x3fd35c and fdes[TX]["lsda"] == 0x3fd32c):
        raise AssertionError()
    evidence = caller(read, fdes, links)
    dyn = elf.get_section_by_name(".rela.dyn")
    names = elf.get_section(dyn["sh_link"])
    if not ([(r["r_info_type"], names.get_symbol(r["r_info_sym"]).name) for r in dyn.iter_relocations()
            if r["r_offset"] == MEMCPY] == [(6, "memcpy")]):
        raise AssertionError()
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    objs = [ELFFile(io.BytesIO(path.read_bytes())) for path in
            sorted((out / "obj").glob("main_context.revm_*.rcgu.o"))]
    definitions = {}
    for o in objs:
        for s in o.get_section_by_name(".symtab").iter_symbols():
            if s.name and s["st_size"] and isinstance(s["st_shndx"], int):
                definitions[s.name] = o, s
    matched, constants = {}, {}
    matched[MAIN], = [pair for name, pair in definitions.items() if "MainContext$GT$7mainnet" in name]
    rows, blob = [], b""
    for a, (length, size, destinations) in CASES.items():
        end = a+length
        if not (fdes[a]["end"] == end and fdes[a]["section"] == ".text"):
            raise AssertionError()
        lsda = fdes[a]["lsda"]
        if not (bool(lsda) == bool(size)):
            raise AssertionError()
        obj, sym = matched[a]
        if not (sym["st_info"]["type"] == "STT_FUNC"):
            raise AssertionError()
        syms = obj.get_section_by_name(".symtab")
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if not (sym["st_value"] == 0 and sym["st_size"] == len(raw) == end-a):
            raise AssertionError()
        tab = obj.get_section_by_name(".gcc_except_table." + sym.name)
        table = tab.data() if tab else b""
        if not (len(table) == size):
            raise AssertionError()
        rels = obj.get_section_by_name(".rela" + sec.name)
        fields = []
        for r, dest in zip(rels.iter_relocations() if rels else [], destinations, strict=True):
            symbol = syms.get_symbol(r["r_info_sym"])
            name = symbol.name or obj.get_section(symbol["st_shndx"]).name
            k, addend = r["r_info_type"], r["r_addend"]
            if not (addend == (12 if dest == 0x457d30 else -4)):
                raise AssertionError()
            field = dict(offset=r["r_offset"], width=4, kind=k, addend=addend, symbol=name, destination=dest)
            if dest in GOT:
                expected, target = GOT[dest]
                if not (k == 9 and expected in name and links[dest] == target):
                    raise AssertionError()
                field["relative_addend"] = target
                if target == ARC:
                    if not (matched.setdefault(ARC, definitions[name]) == definitions[name]):
                        raise AssertionError()
            elif dest == MEMCPY:
                if not (k == 9 and name == "memcpy"):
                    raise AssertionError()
            elif dest == RESUME:
                if not (k == 4 and name == "_Unwind_Resume"):
                    raise AssertionError()
            elif k == 2:
                base = dest-addend-4
                data = data_reference(obj, symbol, base, read, links, definitions, matched)
                if not (constants.setdefault(base, data) == data):
                    raise AssertionError()
            else:
                expected = {0x5be65f0: "JournalInner", TX: "TxEnv", ACCESS: "AccessList",
                            JOURNAL: "journal..Journal", 0x5be7740: "Vec", 0x5be7120: "Log",
                            0x5be7830: "WarmAddresses"}.get(dest, "RawTable")
                if not (k == 4 and expected in name and dest in fdes):
                    raise AssertionError()
                if dest in CASES:
                    pair = definitions[name.removeprefix(".text.")]
                    if name.startswith(".text."):
                        if not (pair[0] is obj and pair[1]["st_shndx"] == symbol["st_shndx"]):
                            raise AssertionError()
                    matched[dest] = pair
            fields.append(field)
        native, exception = read(a, end-a), read(lsda, size) if size else b""
        metrics = check(a, raw, fields, table, native, exception)
        print(hex(a), hex(end), sha(raw), metrics, "LSDA", size)
        for off, why in [(0, "instruction"), (None, "extent")] + ([(-1, "exception table")] if size else []) + [
                (r["offset"], "destination") for r in fields]:
            bad, bad_table = bytearray(native), bytearray(exception)
            if off is None:
                bad.pop()
            elif off == -1:
                bad_table[4] ^= 1
            else:
                bad[off] ^= 1
            try:
                check(a, raw, fields, table, bad, bad_table)
            except AssertionError as e:
                if not (str(e) == why):
                    raise AssertionError()
            else:
                raise AssertionError("accepted corruption")
        print("rejected opcode, truncation,", int(bool(size)), "LSDA and", len(fields), "displacements")
        rows.append(dict(start=a, end=end, fde=fdes[a]["fde"], source_offset=len(blob),
                         symbol=sym.name, target_body_sha256=sha(native), source_body_sha256=sha(raw),
                         comparison=metrics, relocations=fields, lsda_va=lsda, lsda=table.hex()))
        blob += raw
    print("caller", evidence)
    print("data", [(hex(a), len(v["target"])//2) for a, v in constants.items()])
    return blob, dict(target_sha256=prior.SHA, records=rows[:len(LABELS)], helpers=rows[len(LABELS):],
                      caller=evidence, data=list(constants.values()))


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
        w = dict(id=f"node115-revm-main-context-{a:x}", component="foundation", target="node115",
                 dependency="vendored-crates", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO revm-handler 41.0.0 MainContext probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, context call or table edge, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
