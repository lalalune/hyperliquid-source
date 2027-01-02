"""RE-001 static REVM default initialization comparison for #115."""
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

DEFAULT, CLOSURE, SHIM = 0x5be8ff0, 0x5bee2a0, 0x5bee500
INIT, PROVIDER = 0x5be8ae3, 0x5bee2d3
ALLOC, FREE, RESUME = 0x64df480, 0x64df4a0, 0x63f0a50
STATIC, CRYPTO, LOC = 0x64bfdb8, 0x64bff60, 0x64c00b0
GOT = {
    ALLOC: ("_rjem_malloc", 0x6355830), FREE: ("_rjem_sdallocx", 0x635de30),
    0x64df490: ("handle_alloc_error", 0x141e251), 0x64df498: ("handle_error", 0x141e264),
    0x64df4c0: ("panic_in_cleanup", 0x1680cab), 0x64df830: ("unwrap_failed", 0x1680c10),
    0x64e6c78: ("default_ref7DEFAULT", 0x64fdfc0), 0x64e4fb0: ("drop_slow", 0x5be8f70),
    0x64df9f0: ("Once4call", 0x5c87d50),
}
CASES = {
    DEFAULT: ("Interpreter$u20$as$u20$core..default", 0x5be9227, 0x3fd4a0, 48,
              [ALLOC, ALLOC, ALLOC, 0x64e6c78, STATIC, 0x64df490, 0x64e6c78, INIT,
               0x64df498, 0x64df498, 0x64e4fb0, 0x64df4c0, FREE, FREE, RESUME]),
    CLOSURE: ("call_once_force", 0x5bee2d3, None, 0, [CRYPTO, LOC, 0x64df830]),
    SHIM: ("vtable.shim", 0x5bee533, None, 0, [CRYPTO, LOC, 0x64df830]),
}
LABELS = {
    DEFAULT: ("vendored-crates", "revm-interpreter 37.0.3 Interpreter::default"),
    CLOSURE: ("rust-std", "std::sync::Once::call_once_force closure for revm-precompile 41.0.0 crypto"),
    SHIM: ("rust-core", "core::ops::FnOnce vtable shim for revm-precompile 41.0.0 crypto"),
}
METHODS = [0x5bee7b0, 0x5bed690, 0x5bed950, 0x5beb3d0, 0x5beb600, 0x5bec910,
           0x5bed5e0, 0x5bed650, 0x5bebac0, 0x5bed640, 0x5bebb30, 0x5c1b5e0,
           0x5c1b980, 0x5c1c200, 0x5c1c5d0, 0x5c1d370, 0x5c1cea0, 0x5c1d0c0]


def refs(obj, sec):
    syms = obj.get_section_by_name(".symtab")
    for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        yield r, sym, sym.name or obj.get_section(sym["st_shndx"]).name


def location(obj, data, addr, col, read, links):
    if not (data.data() == read(addr, 24) == struct.pack("<QQII", 0, 76, 219, col)):
        raise AssertionError()
    (r, ref, _), = refs(obj, data)
    if not (r["r_offset"] == 0 and r["r_info_type"] == 1):
        raise AssertionError()
    i = ref["st_value"]+r["r_addend"]
    path = obj.get_section(ref["st_shndx"]).data()[i:i+76]
    if not (links[addr] == 0x44e31f and path == read(links[addr], 76)):
        raise AssertionError()
    if not (path.endswith(b"/library/std/src/sync/once.rs")):
        raise AssertionError()
    return path.decode()


def check_table(obj, sec, addr, offset, slots, read, links):
    if not (sec.data_size == offset+8*len(slots)):
        raise AssertionError()
    if not (sec.data() == read(addr, sec.data_size)):
        raise AssertionError()
    names = []
    for i, ((r, sym, name), dest) in enumerate(zip(refs(obj, sec), slots, strict=True)):
        if not (r["r_info_type"] == 1 and r["r_addend"] == 0 and r["r_offset"] == offset+8*i):
            raise AssertionError()
        if not (links[addr+offset+8*i] == dest):
            raise AssertionError()
        names.append(name)
    return names


def helpers(objs, matched, read, links, fdes):
    def find(group, hint, size):
        (obj, sym), = [(o, s) for o in objs[group] for s in o.get_section_by_name(".symtab").iter_symbols()
                       if hint in s.name and s["st_size"] == size and s["st_info"]["type"] == "STT_FUNC"]
        return obj, sym

    def corroborate(obj, sym, addr, dests):
        sec = obj.get_section(sym["st_shndx"])
        size = sec.data_size
        if not (sym["st_size"] == size and fdes[addr]["end"] == addr+size):
            raise AssertionError()
        fields = []
        for (r, ref, name), dest in zip(refs(obj, sec), dests, strict=True):
            if not (r["r_addend"] == -4):
                raise AssertionError()
            if dest in GOT:
                if not (r["r_info_type"] == 9 and GOT[dest][0] in name and links[dest] == GOT[dest][1]):
                    raise AssertionError()
            else:
                if not (r["r_info_type"] == 2):
                    raise AssertionError()
            fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], symbol=name, addend=-4, destination=dest))
        check(addr, sec.data(), fields, b"", read(addr, size), b"")
        return list(refs(obj, sec))

    callers = [0x2317323, 0x3d98003, 0x5b2bda3]
    for site in callers:
        if not (read(site-3, 5) == bytes.fromhex("4c89e7ff15")):
            raise AssertionError()
        if not (site+6+struct.unpack("<i", read(site+2, 4))[0] == 0x64e4fc0):
            raise AssertionError()
        if not (links[0x64e4fc0] == DEFAULT):
            raise AssertionError()
    obj, sym = matched[DEFAULT]
    targets = list(refs(obj, obj.get_section(sym["st_shndx"])))
    corroborate(*find("interpreter", targets[10][2], 56), 0x5be8f70, [FREE, FREE])
    for a, group, hint, tbl, loc, slots in [
        (INIT, "interpreter", targets[7][2], 0x64bfb88, 0x64bfbb0, [0x5be8b80, 0x5be8830]),
        (PROVIDER, "provider", "10initialize", 0x64c0088, 0x64c0048, [SHIM, CLOSURE]),
    ]:
        obj, sym = find(group, hint, 69)
        rel = corroborate(obj, sym, a, [tbl, loc, 0x64df9f0])
        location(obj, obj.get_section(rel[1][1]["st_shndx"]), loc, 20, read, links)
        names = check_table(obj, obj.get_section(rel[0][1]["st_shndx"]), tbl, 24, slots, read, links)
        if not ("vtable.shim" in names[0] and "call_once_force" in names[1]):
            raise AssertionError()
        if a == PROVIDER:
            if not (names == [matched[x][1].name for x in slots]):
                raise AssertionError()
    return dict(interpreter_calls=callers, slot=0x64e4fc0, rc_drop=0x5be8f70,
                interpreter_once=INIT, provider_once=PROVIDER, provider_slots=[SHIM, CLOSURE])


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
    objs = {group: [ELFFile(io.BytesIO(path.read_bytes())) for path in
                    (out / "obj").glob(group+".revm_"+dep+"-*.rcgu.o")]
            for group, dep in [("interpreter", "interpreter"), ("provider", "precompile")]}
    matched = {}
    for a, (hint, end, lsda, size, destinations) in CASES.items():
        if not (fdes[a]["end"] == end and fdes[a]["lsda"] == lsda):
            raise AssertionError()
        matched[a], = [(o, s) for o in objs["interpreter" if a == DEFAULT else "provider"] for s in o.get_section_by_name(".symtab").iter_symbols()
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
            elif dest == INIT:
                if not (k == 4 and "10initialize" in name):
                    raise AssertionError()
            elif dest in (STATIC, CRYPTO, LOC):
                data = obj.get_section(symbol["st_shndx"])
                if not (k == 2 and symbol["st_value"] == 0):
                    raise AssertionError()
                if dest == LOC:
                    field.update(file=location(obj, data, LOC, 49, read, links), line=219, column=49)
                elif dest == STATIC:
                    slots = [0x5be8fc0, 0x161be20, 0x161bd80, 0x5be8fe0, 0x5be8fb0]
                    names = check_table(obj, data, dest, 0, slots, read, links)
                    hints = ["static_clone", "static_to_vec", "static_to_mut", "static_is_unique", "static_drop"]
                    if not (all(h in n for h, n in zip(hints, names, strict=True))):
                        raise AssertionError()
                    for i in (3, 4):
                        helper = obj.get_section(list(refs(obj, data))[i][1]["st_shndx"]).data()
                        if not (slots[i]+len(helper) == fdes[slots[i]]["end"]):
                            raise AssertionError()
                        if not (helper == read(slots[i], len(helper))):
                            raise AssertionError()
                    field.update(slots=slots, references=names)
                else:
                    names = check_table(obj, data, dest, 24, METHODS, read, links)
                    if not ("DefaultCrypto" in names[0] and all("interface6Crypto" in n for n in names[1:])):
                        raise AssertionError()
                    if not (all(t in fdes for t in METHODS)):
                        raise AssertionError()
                    field.update(slots=METHODS, references=names)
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
    evidence = helpers(objs, matched, read, links, fdes)
    print("helper checks", evidence)
    if not (rows[1]["symbol"] != rows[2]["symbol"] and blob[567:618] == blob[618:]):
        raise AssertionError()
    for addr in (0x64c00a0, 0x64c00a8, 0x64e4fc0, 0x64df9f0):
        bad = links.copy()
        bad[addr] ^= 1
        try:
            helpers(objs, matched, read, bad, fdes)
        except AssertionError:
            continue
        raise AssertionError("accepted slot corruption")
    print("rejected two vtable and two GOT mutations")
    return blob, dict(target_sha256=prior.SHA, records=rows, helpers=evidence)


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
        w = dict(id=f"node115-revm-default-initializers-{a:x}", component="foundation", target="node115",
                 dependency=LABELS[a][0], start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a][1]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO REVM public default initialization probes",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, GOT or vtable xref, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        for w, shard in zip(windows, ["vendored-crates-06", "rust-std", "rust-core-02"], strict=True):
            upsert_windows([w], shard=f"research/byte-windows/dep-{shard}.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
