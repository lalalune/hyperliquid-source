"""RE-001 static REVM ArcInner cleanup comparison for #115."""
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

DROP = 0x5be7250
FREE, FMT, PANIC, RESUME = 0x64df4a0, 0x64df6b8, 0x64df4c0, 0x63f0a50
MSG, LOC = 0x9422dd, 0x64bfad8
GOT = {FREE: ("_rjem_sdallocx", 0x635de30), FMT: ("panic_fmt", 0x1680e80),
       PANIC: ("panic_in_cleanup", 0x1680cab)}
CASES = {DROP: ("ArcInner$LT$revm_bytecode..bytecode..BytecodeInner", 0x5be7312,
                0x3fd2a8, 28, [FREE, MSG, LOC, FMT, FREE, RESUME, MSG, LOC, FMT, PANIC])}
LABELS = {DROP: "core::ptr::drop_in_place<ArcInner<revm_bytecode::BytecodeInner>>"}


def caller(obj, sym, read, links, fdes):
    a = 0x5be6db0
    if not (fdes[a]["end"] == 0x5be6fc7 and fdes[a]["lsda"] == 0x3fd258):
        raise AssertionError()
    syms = obj.get_section_by_name(".symtab")
    init, = [s for s in syms.iter_symbols() if "call_once_force" in s.name and s["st_size"] == 535]
    sec = obj.get_section(init["st_shndx"])
    raw, native = sec.data(), read(a, 535)
    if not (len(raw) == len(native)):
        raise AssertionError()
    reloc = {r["r_offset"]: r for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations()}
    mask = {i for off in reloc for i in range(off, off+4)}
    diff = [i for i in range(535) if i not in mask and native[i] != raw[i]]
    if not (len(mask) == 64 and diff == [0x1c7, 0x1c9, 0x1ca, 0x1cb, 0x1cc, 0x1cd, 0x1d0, 0x1d2]):
        raise AssertionError()
    if not (obj.get_section_by_name(".gcc_except_table."+init.name).data() == read(0x3fd258, 48)):
        raise AssertionError()
    if not (native[0x1ff:0x205].hex() == "488d7c2420e8"):
        raise AssertionError()
    if not (native[0x105:0x10a].hex() == "bf80000000"):
        raise AssertionError()

    def target(off, kind, va):
        r = reloc[off]
        if not (r["r_info_type"] == kind):
            raise AssertionError()
        if not (a+off+4+struct.unpack_from("<i", native, off)[0] == va):
            raise AssertionError()
        s = syms.get_symbol(r["r_info_sym"])
        return obj.get_section(s["st_shndx"]), s["st_value"]+r["r_addend"]+4

    drop, pos = target(0x205, 4, DROP)
    if not (drop.name == obj.get_section(sym["st_shndx"]).name and pos == 0):
        raise AssertionError()
    for off, va, length in [(0x2e, 0x4376fd, 1), (0x57, 0x4585b0, 16), (0x63, 0x4585a0, 16)]:
        data, pos = target(off, 2, va)
        if not (data.data()[pos:pos+length] == read(va, length)):
            raise AssertionError()
    if not (read(0x4376fd, 1) == bytes(1)):
        raise AssertionError()
    table, pos = target(0x23, 2, 0x64bfa00)
    if not (pos == 0 and table.data() == read(0x64bfa00, 40) == bytes(40)):
        raise AssertionError()
    names = ["static_clone", "static_to_vec", "static_to_mut", "static_is_unique", "static_drop"]
    slots = [0x5be7330, 0x161be20, 0x161bd80, 0x5be7350, 0x5be7320]
    for i, r in enumerate(obj.get_section_by_name(".rela"+table.name).iter_relocations()):
        if not (r["r_offset"] == 8*i and r["r_info_type"] == 1 and r["r_addend"] == 0):
            raise AssertionError()
        ref = syms.get_symbol(r["r_info_sym"])
        if not (names[i] in (ref.name or obj.get_section(ref["st_shndx"]).name)):
            raise AssertionError()
        if not (links[0x64bfa00+i*8] == slots[i]):
            raise AssertionError()
        if i in (3, 4):
            helper = obj.get_section(ref["st_shndx"]).data()
            if not (fdes[slots[i]]["end"] == slots[i]+len(helper)):
                raise AssertionError()
            if not (helper == read(slots[i], len(helper))):
                raise AssertionError()
    if not (i == 4 and helper == bytes.fromhex("c3")):
        raise AssertionError()
    if not (read(DROP+0x22, 3).hex() == "ff5020"):
        raise AssertionError()
    return dict(start=a, end=a+535, unregistered_differences=diff,
                call=0x5be6fb4, destination=DROP, static_bytes_table=slots,
                empty_hash=read(0x4585a0, 32).hex(), source_sha256=sha(raw),
                target_sha256=sha(native), target_loads=native[0x1c5:0x1d3].hex(),
                probe_loads=raw[0x1c5:0x1d3].hex())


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
    if not (all(ledger[a] == CASES[a][1] for a in LABELS)):
        raise AssertionError()
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    objs = [ELFFile(io.BytesIO(path.read_bytes())) for path in
            (out / "obj").glob("default_arc.default_arc.*.rcgu.o")]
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
            elif dest in (MSG, LOC):
                data = obj.get_section(symbol["st_shndx"])
                if not (k == 2 and data.data() == read(dest, data.data_size)):
                    raise AssertionError()
                if dest == LOC:
                    if not (struct.unpack("<QQII", data.data()) == (0, 86, 91, 18)):
                        raise AssertionError()
                    pointer, = obj.get_section_by_name(".rela"+data.name).iter_relocations()
                    if not (pointer["r_offset"] == 0 and pointer["r_info_type"] == 1):
                        raise AssertionError()
                    path = syms.get_symbol(pointer["r_info_sym"])
                    index = path["st_value"]+pointer["r_addend"]
                    source = obj.get_section(path["st_shndx"]).data()[index:index+86]
                    if not (source == read(links[LOC], 86) and source.endswith(b"/sys/sync/once/futex.rs")):
                        raise AssertionError()
                    field.update(file=source.decode(), line=91, column=18, file_va=links[LOC])
                else:
                    if not (data.data().endswith(b"invalid Once state")):
                        raise AssertionError()
                    field.update(message=data.data().decode())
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
    evidence = caller(obj, sym, read, links, fdes)
    print("caller control", evidence)
    for addr in (0x64bfa20, 0x64bfa18):
        bad = links.copy()
        bad[addr] ^= 1
        try:
            caller(obj, sym, read, bad, fdes)
        except AssertionError:
            continue
        raise AssertionError("accepted vtable corruption")
    print("rejected two static Bytes table mutations")
    return blob, dict(target_sha256=prior.SHA, records=rows, caller=evidence)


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
        w = dict(id=f"node115-revm-default-arc-cleanup-{a:x}", component="foundation", target="node115",
                 dependency="rust-core", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO revm-bytecode 41.0.0 Bytecode::default probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, Once initialization cleanup call, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-rust-core-02.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
