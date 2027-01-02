"""RE-001 static ErrorObject clone and trait table comparison for #115."""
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
CLONE, DROP, OTHER = 0x5bddb30, 0x5bd79f0, 0x16ba050
COPY, RESUME = 0x64df508, 0x63f0a50
MALLOC, FREE, ERROR = 0x64df480, 0x64df4a0, 0x64df498
GOT = {MALLOC: ("_rjem_malloc", 0x6355830),
       FREE: ("_rjem_sdallocx", 0x635de30), ERROR: ("handle_error", 0x141e264)}
DROP_NAME = "drop_in_place$LT$jsonrpsee_types..error..ErrorObject"
CASES = {
    CLONE: ("RpcError$GT$9as_object", 0x5bddca1, 0x3fcec4, 24,
            [MALLOC, COPY, ERROR, MALLOC, COPY, ERROR, RESUME, FREE, RESUME]),
    DROP: (DROP_NAME, 0x5bd7a3a, None, 0, [FREE, FREE]),
    OTHER: (DROP_NAME, 0x16ba09a, None, 0, [FREE, FREE]),
}
LABELS = {CLONE: "RPC trait method cloning jsonrpsee-types ErrorObjectOwned"}
TABLES = {
    0x64bebe8: [DROP, 0x5bd7cf0, 0x2f1ee20, 0x64bebc8, 0x5bd7ac0,
                0x5bd7ae0, 0x5bd7ab0, 0x5bddb20, 0x5bd7ad0, CLONE],
    0x64094b8: [OTHER, 0x16bfe00, 0x2f1ee20, 0x6409498, 0x16bb5b0,
                0x16bb5d0, 0x16bb590, 0x1704b60, 0x16bb5c0, CLONE],
}


def tables(obj, read, links, fdes, verbose=True):
    syms = obj.get_section_by_name(".symtab")
    table, = [s for s in obj.iter_sections() if s.name.startswith(".rela.data.rel.ro")
              and any(r["r_offset"] == 88 and "as_object" in
                      obj.get_section(syms.get_symbol(r["r_info_sym"])["st_shndx"]).name
                      for r in s.iter_relocations())]
    layout = obj.get_section(table["sh_info"]).data()
    if not (len(layout) == 96 and struct.unpack_from("<QQ", layout, 8) == (56, 8)):
        raise AssertionError()
    names = {}
    for r in table.iter_relocations():
        target = syms.get_symbol(r["r_info_sym"])
        if not (r["r_info_type"] == 1 and r["r_addend"] == 0):
            raise AssertionError()
        names[r["r_offset"]] = target.name or obj.get_section(target["st_shndx"]).name
    if not (list(names) == [0, 24, 32, 40, 48, 56, 64, 72, 80, 88]):
        raise AssertionError()
    for name, hint in zip(names.values(), [DROP_NAME, "Debug", "Display", "data.rel.ro",
                                          "Error", "type_id", "description", "Error", "provide",
                                          CASES[CLONE][0]], strict=True):
        if not (hint in name):
            raise AssertionError()
    debug, = [s for s in syms.iter_symbols() if s.name == names[24].removeprefix(".text.")]
    section = obj.get_section(debug["st_shndx"])
    if not (section.data_size == 250):
        raise AssertionError()
    offsets = [r["r_offset"] for r in obj.get_section_by_name(".rela"+section.name).iter_relocations()]
    if not (offsets == [37, 65, 72, 79, 103, 110, 131, 138, 203, 224]):
        raise AssertionError()
    mask = {i for j in offsets for i in range(j, j+4)}
    type_name = names[56].removeprefix(".text.")
    reloc, = obj.get_section_by_name(".rela.text." + type_name).iter_relocations()
    target = syms.get_symbol(reloc["r_info_sym"])
    if not (reloc["r_offset"] == 6 and reloc["r_info_type"] == 2):
        raise AssertionError()
    start = target["st_value"] + reloc["r_addend"] + 4
    probe_id = obj.get_section(target["st_shndx"]).data()[start:start+16].hex()
    if not (len(probe_id) == 32):
        raise AssertionError()
    if verbose:
        print("compiler type ID", probe_id)
    details = []
    for base, expected in TABLES.items():
        if not (read(base, 96) == layout):
            raise AssertionError()
        slots = [links[base+off] for off in names]
        if not (slots == expected and links[slots[3]+24] == slots[2]):
            raise AssertionError()
        if not (links[slots[3]] == slots[0] and read(slots[3]+8, 16) == layout[8:24]):
            raise AssertionError()
        fmt, tid = slots[1], slots[5]
        if not (fdes[fmt]["end"] == fmt+250 and fdes[tid]["end"] == tid+14):
            raise AssertionError()
        if not (all(b == read(fmt+i, 1)[0] for i, b in enumerate(section.data()) if i not in mask)):
            raise AssertionError()
        literals = {}
        for off, lit in [(37, b"ErrorObject"), (65, b"code"), (103, b"message"), (131, b"data")]:
            dest = fmt+off+4+struct.unpack("<i", read(fmt+off, 4))[0]
            if not (read(dest, len(lit)) == lit):
                raise AssertionError()
            literals[lit.decode()] = dest
        if not (read(tid, 6) == bytes.fromhex("4889f80f1005")):
            raise AssertionError()
        if not (tid+10+struct.unpack("<i", read(tid+6, 4))[0] == 0x4526c0):
            raise AssertionError()
        ident = read(0x4526c0, 16).hex()
        if not (ident == "67ca9ee6b1fdc2c5df25dc7b1896b99d"):
            raise AssertionError()
        if verbose:
            print("table", hex(base), "size 56 align 8", hex(base+88), hex(slots[-1]), literals, ident)
        details.append(dict(base=base, slots=slots, literals=literals, target_type_id=ident))
    return dict(compiler_type_id=probe_id, layout=layout.hex(), object_slots=names, tables=details)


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
    memcpy, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_offset"] == COPY]
    if not (memcpy["r_info_type"] == 6 and memcpy["r_addend"] == 0):
        raise AssertionError()
    if not (elf.get_section_by_name(".dynsym").get_symbol(memcpy["r_info_sym"]).name == "memcpy"):
        raise AssertionError()
    for start, end, site, prefix, suffix, dest in [
        (0x5bd74a0, 0x5bd79af, 0x5bd784a, "49894608", "4989461049c70625000000", 0x64bebe8),
        (0x16bffa0, 0x16c0596, 0x16c04e1, "c6072448894708", "48894710", 0x64094b8),
    ]:
        if not (fdes[start]["end"] == end):
            raise AssertionError()
        lea, = [i for i in prior.insns(read(start, end-start), start) if i.address == site]
        if not (lea.mnemonic == "lea" and read(site, 3) == bytes.fromhex("488d05")):
            raise AssertionError()
        if not (site + 7 + struct.unpack("<i", read(site+3, 4))[0] == dest):
            raise AssertionError()
        if not (read(site-len(prefix)//2, len(prefix)//2).hex() == prefix):
            raise AssertionError()
        if not (read(site+7, len(suffix)//2).hex() == suffix):
            raise AssertionError()
        print("constructor", hex(site), prefix, read(site, 7).hex(), suffix, hex(dest))
    for a, site in [(0x5bdbf30, 0x5bdc34a), (0x5bdd2f0, 0x5bdd324)]:
        insn, = [i for i in prior.insns(read(a, fdes[a]["end"]-a), a) if i.address == site]
        if not (insn.mnemonic == "call" and read(site, 5) == bytes.fromhex("41ff542458")):
            raise AssertionError()
        if not (read(site+5, 4) == bytes.fromhex("498b0424")):
            raise AssertionError()
        print("compatible call", hex(site), read(site, 9).hex())
    with (HERE.parent / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16)
                  for r in csv.DictReader(f, delimiter="\t") if not r["same_neighbour_attribution_inference"]}
    if not (all(ledger[a] == CASES[a][1] for a in LABELS)):
        raise AssertionError()
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    objs = [ELFFile(io.BytesIO(path.read_bytes())) for path in
            (out / "obj").glob("clone_rpc.clone_rpc.*.rcgu.o")]
    matched = {}
    for a, (hint, end, lsda, size, destinations) in CASES.items():
        if not (fdes[a]["end"] == end and fdes[a]["lsda"] == lsda):
            raise AssertionError()
        matched[a], = [(o, s) for o in objs for s in o.get_section_by_name(".symtab").iter_symbols()
                       if hint in s.name and s["st_size"] == end-a and s["st_info"]["type"] == "STT_FUNC"]
    rows, blob = [], b""
    for a, (hint, end, lsda, size, destinations) in CASES.items():
        obj, sym = matched[a]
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
        for r, dest in zip(rels.iter_relocations(), destinations, strict=True):
            symbol = syms.get_symbol(r["r_info_sym"])
            name = symbol.name or obj.get_section(symbol["st_shndx"]).name
            k = r["r_info_type"]
            if not (r["r_addend"] == -4):
                raise AssertionError()
            field = dict(offset=r["r_offset"], width=4, kind=k, addend=-4, symbol=name, destination=dest)
            if dest in GOT:
                expected, target = GOT[dest]
                if not (k == 9 and expected in name and links[dest] == target):
                    raise AssertionError()
                field["relative_addend"] = target
            elif dest == COPY:
                if not (k == 9 and name == "memcpy"):
                    raise AssertionError()
                field["dynamic_import"] = name
            else:
                if not (dest == RESUME and k == 4 and name == "_Unwind_Resume"):
                    raise AssertionError()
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
    dispatch = tables(matched[CLONE][0], read, links, fdes)
    for base in TABLES:
        for off in [0, 24, 56, 88]:
            bad = links.copy()
            bad[base+off] ^= 1
            try:
                tables(matched[CLONE][0], read, bad, fdes, verbose=False)
            except AssertionError:
                continue
            raise AssertionError("accepted vtable corruption")
    print("rejected 8 vtable mutations")
    return blob, dict(target_sha256=prior.SHA, records=rows[:1], helpers=rows[1:], dispatch=dispatch)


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
        w = dict(id=f"node115-jsonrpc-error-clone-{a:x}", component="foundation", target="node115",
                 dependency="vendored-crates", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO jsonrpsee-types 0.26.1 and serde_json 1.0.154",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, two vtable references, equal-size compiler symbol",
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
