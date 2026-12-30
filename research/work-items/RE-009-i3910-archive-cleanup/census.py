"""RE-009. Match the system transaction and read-precompile cleanups of archive rows."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "research/work-items/RE-009-i3910-archive-tx-placement"))
from check import SHA, addresses, one, require, sha, word
from visitor import compare, data, function, read, rows, secs

WINDOW_PREFIX = "node115-storage-archive-cleanup-"
VEC, ITEM, TX, RECEIPT = 0x2327e80, 0x230d220, 0x23097b0, 0x2310540
FDE = {r["start"]: r["fde"] for r in rows}


def extent(a):
    return word(read(FDE[a]+12, 4), 0)


def symbols(path):
    with path.open("rb") as f:
        elf = ELFFile(f)
        return {s.name: s["st_size"] for s in elf.get_section_by_name(".symtab").iter_symbols()
                if s["st_info"]["type"] == "STT_FUNC"}


def check_cie(path, symbol, pos, dyn):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        rels = elf.get_section_by_name(".rela.eh_frame")
        syms = elf.get_section(rels["sh_link"])
        refs = {}
        for r in rels.iter_relocations():
            sym = syms.get_symbol(r["r_info_sym"])
            name = sym.name or elf.get_section(sym["st_shndx"]).name
            refs[r["r_offset"]] = (name, r["r_info_type"], r["r_addend"])
        eh = elf.get_section_by_name(".eh_frame").data()
        f = one(i for i, v in refs.items() if v == (".text."+symbol, 2, 0))-8
        c = f+4-word(eh, f+4)
        source = eh[c:c+4+word(eh, c)]
        require(refs[c+19] == ("DW.ref.rust_eh_personality", 2, 0), "personality relocation")
    addr = pos+4-word(read(pos+4, 4), 0)
    target = read(addr, 4+word(read(addr, 4), 0))
    slot = addr+19+word(target, 19)
    require(target[:19]+bytes(4)+target[23:] == source and source[9:14] == b"zPLR\0"
            and source[18] == 0x9b and source[23:25] == b"\x1b\x1b", "CIE mismatch")
    require(dyn[slot] == ("relative", 0x5cad7b0), "personality destination")
    print("CIE", hex(addr), "personality", hex(slot), "-> 0x5cad7b0")
    return dict(cie=hex(addr), personality_slot=hex(slot), cie_unplaced=source.hex())


def check(directory):
    path = directory/"150.rcgu.o"
    syms = symbols(path)
    vec = one(k for k, v in syms.items() if "alloc..vec..Vec" in k and "4drop17h" in k and v == 173)
    item = one(k for k in syms if "drop_in_place$LT$node115_archive_block..wire..SystemTxWire$GT" in k)
    require(syms[item] == 99 and symbols(directory/"225.rcgu.o")[item] == 212, "item control")
    dyn, stub = addresses(data, secs)
    panic = one(k for k, v in dyn.items() if v == ("relative", 0x1680cab))
    require(stub == 0x63f0a50 and panic == 0x64df4c0, "runtime bindings")
    for call in (0x2a97994, 0x2ac26c7, 0x230e723):
        require(read(call, 1) == b"\xe8" and call+5+word(read(call+1, 4), 0) == VEC, "vector xref")
    require(extent(TX) == 637 and extent(RECEIPT) == 239, "callee extents")
    results, blob = [], bytearray()
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        d = Path(tmp)
        (d/path.name).symlink_to(path.resolve())
        child, edges, _, _ = function(d, item)
        tx, rc = (edges[i][0].removeprefix(".text.") for i in (0x13, 0x36))
        require("transaction..TransactionWire" in tx and "wire..ReceiptWire" in rc, "field types")
        require((syms[tx], syms[rc]) == (591, 239), "callee control")
        tx_hash = "d802494e87dfd903c1648e7c2f12c46f02bde1c7b26005a246ba8459ec72bfd4"
        rc_hash = "695a9238a9bc69c3f229cff6b47f9b9c65c2c217eeacbd3a04d98f8afcef0d09"
        require(sha(read(TX, 637)) == tx_hash and sha(read(RECEIPT, 239)) == rc_hash, "prior callees")
        receipt = function(d, rc)[0]
        rc_target = read(RECEIPT, 239)
        require(receipt[10] == 0x48 and rc_target[10] == 0x50, "equal-length negative control")
        print("ReceiptWire raw equal", sum(a == b for a, b in zip(receipt, rc_target)), "of 239")
        # Determine the cleanup target without reading the vector's call field.
        matches = [a for a in FDE if extent(a) == len(child) and read(a, 18) == child[:18]]
        require(matches == [ITEM], "ambiguous item")
        print("99-byte FDE with compiler prefix", hex(matches[0]), "unique")
        print("TransactionWire 591 vs 637, ReceiptWire 239 vs 239, threshold 225 item 212 vs 99")
        for addr, sym, n in ((ITEM, item, 99), (VEC, vec, 173)):
            refs, target, body = compare(d, sym, addr, n)
            _, _, fde, lsda = function(d, sym)
            require(len(refs) == (5 if addr == ITEM else 7), "field count")
            bindings = {".text."+tx: TX, ".text."+rc: RECEIPT, ".text."+item: matches[0],
                        "_Unwind_Resume": stub,
                        one({s for s, _, _ in refs.values() if "panic_in_cleanup" in s}): panic}
            place(path, sym, addr, n, refs, target, body, bindings, fde, lsda, dyn,
                  28 if addr == ITEM else 36, results, blob)
    check_maps(directory.parent/"maps", dyn, stub, panic, results, blob)
    print("PASS 1501/1501 placed, 44 destination shifts, 1501 bit flips, truncations and shifts")
    return results, bytes(blob)


def place(path, sym, addr, n, refs, target, body, bindings, fde, lsda, dyn,
          expected_lsda, results, blob):
    placed, fields = bytearray(body), []
    for off, (name, kind, add) in sorted(refs.items()):
        dest = bindings[name]
        require(add == -4 and kind == (9 if dest in (0x64df4a0, 0x64df4c0) else 4), "RELA kind/addend")
        struct.pack_into("<i", placed, off, dest + add - addr - off)
        fields.append(dict(offset=off, kind=kind, symbol=name, addend=add, destination=hex(dest)))
    require(placed == target, "placement")
    for i in range(n):
        bad = bytearray(placed)
        bad[i] ^= 1
        require(bad != target, "accepted bit flip")
    for field in fields:
        bad = bytearray(placed)
        off = field["offset"]
        struct.pack_into("<i", bad, off, word(bad, off)+1)
        require(bad != target, "accepted destination shift")
    pos = FDE[addr]
    require(len(lsda) == expected_lsda, "LSDA size")
    cie_info = check_cie(path, sym, pos, dyn)
    results.append(dict(**cie_info, start=addr, end=addr+n, symbol=sym, source_offset=len(blob),
                        source_body_sha256=sha(placed), target_sha256=sha(target),
                        unplaced=body.hex(), fields=fields, fde=hex(pos), cfi=fde[21:].hex(),
                        lsda=hex(pos+17+word(read(pos+17, 4), 0)), lsda_hex=lsda.hex()))
    blob.extend(placed)


ITER, SLICE, GUARD = 0x24812e0, 0x24af750, 0x2435970


def check_maps(directory, dyn, stub, panic, results, blob):
    for call, dest in [(0x2a97a78, ITER), (0x2a97a97, SLICE), (0x2a97aa2, SLICE),
                       (0x2a97aef, SLICE), (0x2aaa2c5, ITER), (0x2aaa2e9, SLICE),
                       (0x2aaa2f4, SLICE), (0x2aaa332, SLICE)]:
        require(read(call, 1) == b"\xe8" and call+5+word(read(call+1, 4), 0) == dest, "map xref")
    require(dyn[0x64df4a0] == ("relative", 0x635de30), "sdallocx slot")
    path = one(p for p in directory.glob("*.rcgu.o") if 430 in symbols(p).values())
    syms = symbols(path)
    def named(n, part):
        return one(k for k, size in syms.items() if size == n and part in k)
    guard = named(411, "IntoIter")
    it = named(430, "IntoIter")
    sl = named(388, "UniqueMap")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        d = Path(tmp)
        (d/path.name).symlink_to(path.resolve())
        _, edges, _, _ = function(d, it)
        _, slice_edges, _, _ = function(d, sl)
        bindings = {"_rjem_sdallocx": 0x64df4a0, "_Unwind_Resume": stub,
                    one({s for s, _, _ in edges.values() if "panic_in_cleanup" in s}): panic}
        # The registered lower levels are independent witnesses. Follow the
        # compiler symbols, checking the complete destination FDEs again.
        for edge, part, dest, n in [
                (edges[0x1a], "dying_next", 0x2442b80, 938),
                (edges[0x93], "IntoIter", 0x2483990, 231),
                (edges[0x121], "ReadPrecompileInput", 0x24abca0, 186),
                (slice_edges[0x16d], "UniqueMap", 0x24aecf0, 298)]:
            name = edge[0]
            require(part in name and edge[1:] == (4, -4), "child identity")
            local = name.removeprefix(".text.").split(".llvm.")[0]
            sym = named(n, local)
            compare(d, sym, dest, n)
            bindings[name] = dest
        # Resolve the guard without looking at the iterator's cleanup call.
        obj, rel, _, _ = function(d, guard)
        candidates = [a for a in FDE if extent(a) == len(obj) and read(a, 25) == obj[:25]]
        hits = []
        for a in candidates:
            trial = bytearray(obj)
            for off, (name, _, add) in rel.items():
                struct.pack_into("<i", trial, off, bindings[name]+add-a-off)
            if trial == read(a, len(obj)):
                hits.append(a)
        print("guard candidates", [hex(a) for a in candidates], "placed", [hex(a) for a in hits])
        require(len(candidates) == 3 and hits == [GUARD], "ambiguous guard")
        bindings[".text."+guard] = one(hits)
        for addr, sym, n, fields, size in [(GUARD, guard, 411, 10, 40),
                                           (ITER, it, 430, 12, 60), (SLICE, sl, 388, 10, 48)]:
            refs, target, body = compare(d, sym, addr, n)
            _, _, fde, lsda = function(d, sym)
            require(len(refs) == fields, "map field count")
            place(path, sym, addr, n, refs, target, body, bindings, fde, lsda, dyn, size, results, blob)


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r["start"], r["end"]
        label, dep = {ITEM: ("SystemTxWire drop", "rust-core"),
                      VEC: ("Vec<SystemTxWire> Drop::drop", "rust-alloc"),
                      GUARD: ("ReadPrecompileCalls outer iterator unwind guard", "rust-core"),
                      ITER: ("ReadPrecompileCalls outer IntoIter drop", "rust-core"),
                      SLICE: ("ReadPrecompileCalls outer pair slice drop", "rust-core")}[start]
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115", dependency=dep,
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 sysroot with archive types and placed RELA fields",
                            boundary_basis="Complete ELF FDE, STT_FUNC, xrefs, CFI and LSDA",
                            source=dict(path=b, encoding="binary", offset=r["source_offset"],
                                        length=end-start, body_sha256=r["source_body_sha256"])))
    return dict(windows=windows, evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/fp-storage.json"
    old = index.read_bytes()
    require(shard.relative_to(ROOT).as_posix() in json.loads(old)["shards"], "storage shard")
    register(HERE)
    doc, storage = json.loads(index.read_bytes()), json.loads(shard.read_bytes())
    new = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    require(len(new) == 5, "registered rows")
    storage["windows"].extend(new)
    doc["windows"] = [w for w in doc["windows"] if w not in new]
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n", encoding="utf-8")
    fmt = dict(indent=2) if old.startswith(b"{\n") else dict(separators=(",", ":"))
    index.write_text(json.dumps(doc, ensure_ascii=False, **fmt)+"\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("suffix", choices=("a", "b"))
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    print("RE-009 #3910 Linux x86-64 node #115", SHA)
    records, blob = check(ROOT/f"work/sysvec12-{args.suffix}/objects")
    doc = dict(target_sha256=SHA, records=records)
    for name, content in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)
    if args.register:
        register_storage()
