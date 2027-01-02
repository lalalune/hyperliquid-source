"""RE-001 static comparison of #115 REVM cache and rehash callback."""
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
from rebuild import compare, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
CACHE, CALLBACK, INSERT = 0x5be62f0, 0x5be4280, 0x5be54c0
RESERVE, ARC, DEFAULT = 0x64e6c98, 0x64e4fa8, 0x64e6c78
SEED, SLOW, PANIC, RESUME = 0x64dfa78, 0x64e22e8, 0x64df4c0, 0x63f0a50
EMPTY, KECCAK, MASK = 0x64bf8e8, 0x4585a0, 0x450790
GOT = {SEED: ("GLOBAL_SEED_STORAGE", 0x64ffe90), SLOW: ("init_slow", 0x1770b40),
       DEFAULT: ("Bytecode11default_ref7DEFAULT", 0x64fdfc0), ARC: ("9drop_slow", 0x5bde820),
       RESERVE: ("reserve_rehash", 0x5be4680), PANIC: ("panic_in_cleanup", 0x1680cab)}
CALLS = {INSERT: "6insert", 0x5be5ffa: "10initialize", 0x5be6100: "Vec",
         0x5be43f0: "RawTable", 0x5be4500: "RawTable", RESUME: "_Unwind_Resume", 0x5be57d0: "4hash"}
# None denotes the local-exec thread-pointer displacement.
CASES = {
    CACHE: (755, 48, [None, None, SEED, EMPTY+16, EMPTY, DEFAULT, KECCAK+16, KECCAK, INSERT, ARC,
                     INSERT, ARC, None, None, EMPTY+16, EMPTY, None, None, EMPTY+16, EMPTY, SLOW,
                     DEFAULT, 0x5be5ffa, DEFAULT, 0x5be5ffa, SLOW, SLOW, 0x5be6100, 0x5be43f0,
                     0x5be4500, 0x5be43f0, RESUME, PANIC]),
    CALLBACK: (21, 0, [ARC]),
    INSERT: (580, 28, [SEED, 0x5be57d0, MASK, RESERVE, ARC, RESUME, PANIC]),
}
LABELS = {CACHE: "revm_database::Cache::default",
          CALLBACK: "core::ops::function::FnOnce::call_once (rehash 40-byte cache entries)"}


def check(a, raw, fields, table, native, exception):
    if not (len(native) == len(raw)):
        raise AssertionError("extent")
    metrics = compare(raw, native, fields)
    if not (metrics["relocation_qualified"]):
        raise AssertionError("instruction")
    for r in fields:
        off = r["offset"]
        value, = struct.unpack_from("<i", native, off)
        if r["kind"] == 23:
            if not (value == r["fs_displacement"]):
                raise AssertionError("destination")
        else:
            if not (a+off+(5 if r["addend"] == -5 else 4)+value == r["destination"]):
                raise AssertionError("destination")
    if not (table == exception):
        raise AssertionError("exception table")
    return metrics


def edges(read, links, fdes):
    def edge(a, prefix, end, dest):
        code = read(a, len(prefix)+4)
        if not (code[:-4] == prefix and a+len(code) == end):
            raise AssertionError()
        if not (end+struct.unpack("<i", code[-4:])[0] == dest):
            raise AssertionError()
        return dict(site=a, bytes=code.hex(), destination=dest)
    if not (fdes[0x2a098b0]["end"] >= 0x2a09902):
        raise AssertionError()
    if not (links[0x64e6f58] == CACHE):
        raise AssertionError()
    if not (fdes[0x5be4680]["end"] >= 0x5be4725):
        raise AssertionError()
    if not (read(0x5be471b, 5) == bytes.fromhex("b928000000")):
        raise AssertionError()
    return [edge(0x2a098f4, bytes.fromhex("488dbc2478030000ff15"), 0x2a09902, 0x64e6f58),
            edge(0x5be470f, bytes.fromhex("4c8d05"), 0x5be4716, CALLBACK),
            edge(0x5be4720, b"\xe8", 0x5be4725, 0x5be3ee0)]


def literal(obj, sym, base, read, links):
    section = obj.get_section(sym["st_shndx"])
    size = 16 if base == MASK else 32
    data = section.data()[sym["st_value"]:][:size]
    if not (len(data) == size and data == read(base, size)):
        raise AssertionError()
    if base == EMPTY:
        rel, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
        if not ((rel["r_info_type"], rel["r_offset"], rel["r_addend"]) == (1, 0, 0)):
            raise AssertionError()
        ptr = obj.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
        if not (obj.get_section(ptr["st_shndx"]).data()[:16] == read(links[base], 16) == b"\xff"*16):
            raise AssertionError()
        if not (links[base] == 0x450150):
            raise AssertionError()
    return data.hex()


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
    if not (fdes[CACHE]["lsda"] == 0x3fd1d4):
        raise AssertionError()
    evidence = edges(read, links, fdes)
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    objs = [ELFFile(io.BytesIO(path.read_bytes())) for path in
            sorted((out / "obj").glob("cache.revm_database-*.rcgu.o"))]
    funcs = {s.name: (o, s) for o in objs for s in o.get_section_by_name(".symtab").iter_symbols()
             if s["st_size"] and s["st_info"]["type"] == "STT_FUNC"}
    cache, = [name for name in funcs if "in_memory_db..Cache$u20$as" in name and "7default" in name]
    callback, = [name for name in funcs if "FnOnce9call_once" in name and funcs[name][1]["st_size"] == 21]
    matched, constants, labels = {CACHE: cache, CALLBACK: callback}, {}, {}
    rows, blob = [], b""
    for a, (length, size, destinations) in CASES.items():
        end = a+length
        if not (fdes[a]["end"] == end and fdes[a]["section"] == ".text"):
            raise AssertionError()
        lsda = fdes[a]["lsda"]
        if not (bool(lsda) == bool(size)):
            raise AssertionError()
        obj, sym = funcs[matched[a]]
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
            k, addend, off = r["r_info_type"], r["r_addend"], r["r_offset"]
            field = dict(offset=off, width=4, kind=k, addend=addend, symbol=name)
            if not (labels.setdefault(dest, name) == name):
                raise AssertionError()
            if dest is None:
                if not (k == 23 and addend == 0 and "PER_HASHER_NONDETERMINISM" in name):
                    raise AssertionError()
                if not (raw[off-5:off].hex() in ("64488b0425", "6448890425", "644c333425", "644c893425")):
                    raise AssertionError()
                if not (raw[off:off+4] == bytes(4)):
                    raise AssertionError()
                field["fs_displacement"] = -1400
            else:
                field["destination"] = dest
                if dest in GOT:
                    hint, addr = GOT[dest]
                    if not (k == 9 and addend == -4 and hint in name and links[dest] == addr):
                        raise AssertionError()
                    field["relative_addend"] = addr
                elif dest in CALLS:
                    if not (k == 4 and addend == -4 and CALLS[dest] in name):
                        raise AssertionError()
                    if dest == INSERT:
                        matched[dest] = name
                else:
                    if not (k == 2):
                        raise AssertionError()
                    expected = {EMPTY+16: 12, KECCAK+16: 12, MASK: -5}.get(dest, -4)
                    if not (addend == expected):
                        raise AssertionError()
                    base = dest-16 if addend == 12 else dest
                    constants[hex(base)] = literal(obj, symbol, base, read, links)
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
    # Tie the callback to the reserve symbol actually used by the rebuilt insert.
    obj, reserve = funcs[labels[RESERVE]]
    if not (obj is funcs[callback][0]):
        raise AssertionError()
    section = obj.get_section(reserve["st_shndx"])
    syms = obj.get_section_by_name(".symtab")
    refs = obj.get_section_by_name(".rela"+section.name)
    ref, = [r for r in refs.iter_relocations()
            if syms.get_symbol(r["r_info_sym"])["st_shndx"] == funcs[callback][1]["st_shndx"]]
    off = ref["r_offset"]
    if not (ref["r_info_type"] == 2 and ref["r_addend"] == -4):
        raise AssertionError()
    if not (section.data()[off-3:off+18] == bytes.fromhex("488d0500000000488944245848c744246028000000")):
        raise AssertionError()
    negative = dict(name=reserve.name, source_size=reserve["st_size"], reference=off,
                    target_size=fdes[links[RESERVE]]["end"]-links[RESERVE], start=links[RESERVE])
    if not (negative["target_size"] != negative["source_size"]):
        raise AssertionError()
    print("reserve extent mismatch", negative)
    print("edges", evidence)
    return blob, dict(target_sha256=prior.SHA, records=rows[:2], helpers=rows[2:],
                      edges=evidence, constants=constants, reserve=negative)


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
        w = dict(id=f"node115-revm-cache-default-{a:x}", component="foundation", target="node115",
                 dependency="vendored-crates" if a == CACHE else "rust-core", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO revm-database 41.0.0 Cache probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, eth_call or rehash edge, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows[1:], shard="research/byte-windows/dep-rust-core-02.json", evidence=pins)
        upsert_windows(windows[:1], shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
