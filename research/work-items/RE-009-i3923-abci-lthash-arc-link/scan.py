"""Static link of the ABCI prefix caller to the storage scanner and decoder."""
import io
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile

import backend
import joined
import revm
from revm import HERE, WORK, h, u, SHA, require, sha

ROWS = "--rows" in sys.argv
ITERATOR = ROWS or "--iterator" in sys.argv
COLD = ITERATOR or "--cold" in sys.argv
SCAN = WORK/"RE-009-i3910-slot-scan-match"


def model(source):
    src = joined.model(source)
    # Use the same SlotKey in the scan, LtHash serializer and table key.
    src = src.replace("type Key = [u64; 7];", "use rows18::SlotKey as Key;")
    src = src.replace("type Slot = [u64; 4];", "type Slot = U256;")
    src = src.replace("slot_read(&t.db, *k)", "slot_read(&t.db, k.clone())")
    src = src.replace("store(t, (*k, v))", "store(t, (k.clone(), v))")
    for var in ("k", "self"):
        src = src.replace("&"+var+"[4..].as_bytes()[..20]", var+".address.as_slice()")
        src = src.replace(var+"[..4].iter().rev()", var+".slot.as_limbs().iter().rev()")
    src = src.replace("let mut bytes = v.as_bytes()", "let mut bytes = v.as_limbs().as_bytes()")

    # Reuse the MIT storage implementation. Keep its DB table distinct
    # from the enclosing ABCI state, and the two error models separate.
    code = (SCAN/"main.rs").read_text()
    code = code[code.index("use alloy_primitives"):code.index("fn main()")]
    code = code.replace("use alloy_primitives::{Address, U256};", "use alloy_primitives::U256;")
    code = code.replace("hint::black_box, ", "").replace("Address::from_slice", "alloy_primitives::Address::from_slice")
    code = code.replace("trait Key", "trait ParseKey").replace("impl Key for", "impl ParseKey for")
    code = code.replace("Table<", "Storage<").replace("    fn scan(", "    #[inline(never)]\n    fn scan(")
    code = code.replace("rowerror::Error, Holder", "rowerror::Error as ScanError, Holder")
    code = code.replace("Error::Owned", "ScanError::Owned").replace("Result<(), Error>", "Result<(), ScanError>")
    i = src.index("// Separate destructor")
    j = src.index("#[no_mangle]\npub unsafe fn remove_batch")
    src = src[:i] + "use rows18::Row;\n" + code + src[j:]
    src = src.replace("scan(&t.db, prefix)", "(&*t.db.as_ptr().cast::<Storage<Key, Slot>>()).scan(prefix)")
    src = src.replace("rows = s.1;", "rows = s.rows;").replace("drop(s.0);", "drop(s.status);")
    src = src.replace("reserve_slots as *const (),", """reserve_slots as *const (),
        Storage::<Key,Slot>::scan as *const (),
        rocksdb::DBRawIterator::status as *const (),
        std::ptr::drop_in_place::<std::io::Error> as *const (),""")
    if ITERATOR:
        src = src.replace("reserve_slots as *const (),",
                          "reserve_slots as *const (), std::ptr::drop_in_place::<ScanError> as *const (),")
    return src


def configure(p, commands):
    db = backend.configure(p, commands)
    more = db[:-2] + "-p alloy-primitives -p serde -p base64@0.20.0 -p rmp-serde".split()
    subprocess.run(more, cwd=p, check=True)
    libs = "db-target/release/deps"
    externs = {}
    for name in ("alloy_primitives", "base64", "rmp_serde", "serde"):
        lib, = sorted((p/libs).glob("lib"+name+"-*.rlib"))
        externs[name] = name+"="+libs+"/"+lib.name
        commands[-1].extend(["--extern", externs[name]])
    for name in ("rows.rs", "rowerror.rs"):
        src = (SCAN/name).read_text().replace("pub struct SlotKey", "#[derive(Clone)]\npub struct SlotKey")
        if ROWS and name == "rowerror.rs":
            require(src.count("#[inline(never)]") == 1, "error release hint")
            src = src.replace("#[inline(never)]", "")
        (p/name).write_text(src)
    rows = ["rustc", "+1.95.0", "--crate-type=rlib", "--edition=2021", "-O",
            "-Coverflow-checks=yes", "-Ccodegen-units=16", "--crate-name", "rows18",
            "-L", "dependency="+libs, "--extern", externs["alloy_primitives"], "rows.rs"]
    commands[-1].extend(["--extern", "rows18=librows18.rlib"])
    if COLD:
        commands[-1].insert(6, "-Cllvm-args=-inline-cold-callsite-threshold=60")
    if ITERATOR:
        cmd = commands[-1]
        cmd[cmd.index("-Ccodegen-units=3")] = "-Ccodegen-units=5"
    commands.insert(-1, rows)
    return [db, more]


# Follow specific references from matched bodies. Select copies by the
# linked displacement, not symbol name alone. Keep failed callees whole.
EDGES = {
    0x3c27d10: {0x24: 0x3d4a1f0, 0x10b: 0x3c29370, 0x1da: 0x3d4c440, 0x200: 0x3cfb490},
    0x3d4a1f0: {0x50: 0x44e5db0, 0x247: 0x3d48180, 0x2ed: 0x46f4390, 0x3c7: 0x3d57b50,
                0x3df: 0x3d55df0, 0x3ee: 0x3d55e60, 0x3fb: 0x3d55df0, 0x40a: 0x46eccb0,
                0x414: 0x3d55e60},
    0x3c29370: {0x7a: 0x43bee90, 0xbb: 0x3d9e820, 0x111: 0x3d102b0},
    0x3d48180: {0x52: 0x3151e90, 0x8f: 0x4303530, 0xaf: 0x3d39fd0,
                0x118: 0x3d57fc0, 0x18f: 0x3d580a0},
    0x3d580a0: {0x1e: 0x3d57fc0},
}
UNEQUAL = {0x3d4c440, 0x3cfb490, 0x3d55df0, 0x3d55e60, 0x3151e90, 0x3d57fc0}
if ITERATOR:
    UNEQUAL.remove(0x3d55df0)
VECTORS = (0x3cfb490, 0x3d55e60)
if ROWS:
    for va in VECTORS:
        EDGES[va] = {8: 0x3da4c20}
        UNEQUAL.remove(va)
    UNEQUAL.add(0x3da4c20)
IMPORTS = {
    "rocksdb_readoptions_create": 0x5d34c90, "rocksdb_create_iterator": 0x5d34520,
    "rocksdb_iter_seek": 0x5d34840, "rocksdb_iter_next": 0x5d348e0,
    "rocksdb_iter_valid": 0x5d34810, "rocksdb_iter_key": 0x5d34900,
    "rocksdb_iter_value": 0x5d34920, "rocksdb_iter_destroy": 0x5d347e0,
    "rocksdb_readoptions_destroy": 0x5d34d20, "rocksdb_iter_get_error": 0x5d34970,
    "sdallocx": 0x635de30, "malloc": 0x6355830, "calloc": 0x6355900,
}


def teardown(fn, va, target, candidate, addr, slots):
    """Place every import in both images and check the capacity branches."""
    iterator = va == 0x3d55df0
    delta = 10 if iterator else 0
    expected = [(23+delta, "rocksdb_readoptions_destroy"),
                (48+delta, "sdallocx"), (81+delta, "sdallocx")]
    if iterator:
        expected.insert(0, (23, "rocksdb_iter_destroy"))
    uses = [s for s in slots if s[0] == va]
    require([(s[1], s[-1]) for s in uses] == expected and
            [(r["offset"], r["kind"], r["addend"]) for r in fn.relocations] ==
            [(off, 9, -4) for off, _ in expected], "teardown fields")
    branches = [(36, 52, 0x70), (38, 52, 0x73), (59, 85, 0x74), (64, 85, 0x74)]
    for start, body, index in [(va, target, 2), (addr, candidate, 4)]:
        placed = bytearray(fn.body)
        for use in uses:
            off, slot = use[1], use[index]
            opcode = b"\xff\x25" if off == 81+delta else b"\xff\x15"
            require(body[off-2:off] == opcode, "call versus tail")
            struct.pack_into("<i", placed, off, slot-start-off-4)
        require(placed == body and placed != body[:-1], "placed body")
        for use in uses:
            shifted = placed.copy()
            struct.pack_into("<i", shifted, use[1], use[index]+1-start-use[1]-4)
            require(shifted != body, "shifted import")
        for i in range(len(body)):
            placed[i] ^= 1
            require(placed != body, "changed placed byte")
            placed[i] ^= 1
        for site, dest, opcode in branches:
            k = site+delta
            require(body[k] == opcode and k+2+body[k+1] == dest+delta, "capacity branch")
    return dict(object_hex=fn.body.hex(), node_hex=target.hex(), linked_hex=candidate.hex(),
                branches=[[site+delta, dest+delta] for site, dest, _ in branches],
                edits_rejected_per_image=len(target))


def compare(p, node, t, source, commands):
    linked = (p/"linked").read_bytes()
    elf = ELFFile(io.BytesIO(linked))
    symbols = elf.get_section_by_name(".symtab")
    dyn = elf.get_section_by_name(".dynsym")
    rels = list(elf.get_section_by_name(".rela.dyn").iter_relocations())
    imports = {r["r_offset"]: dyn.get_symbol(r["r_info_sym"]).name for r in rels
               if r["r_info_type"] == 6 and not r["r_addend"]}
    relative = {r["r_offset"]: r["r_addend"] for r in rels if r["r_info_type"] == 8}
    funcs = h.functions([*sorted(p.glob("linked.linked*.rcgu.o")), *sorted(p.glob("linked.rows18*.rcgu.o"))],
                        "", strict=False)

    # The std::io::Error drops have one name but distinct CGU bodies.
    for obj in sorted(p.glob("linked.linked*.rcgu.o")):
        funcs.extend(h.functions([obj], "42drop_in_place$LT$std..io..error..Error"))

    def read(addr, size):
        sec, = [s for s in elf.iter_sections() if s["sh_flags"] & 2 and
                s["sh_addr"] <= addr and addr + size <= s["sh_addr"]+s["sh_size"]]
        off = addr-sec["sh_addr"]
        return sec.data()[off:off+size]

    def ref(body, start, off):
        return start+off+4+struct.unpack_from("<i", body, off)[0]

    rows, mismatch, edges, slots, data = {}, {}, [], [], []
    root, = symbols.get_symbol_by_name("remove_batch")
    todo = [(0x3c27d10, root["st_value"], root.name)]
    seen = {}
    while todo:
        va, addr, name = todo.pop(0)
        if va in seen:
            require(seen[va] == (addr, name), "split copy")
            continue
        seen[va] = (addr, name)
        sym, = [s for s in symbols.get_symbol_by_name(name) if s["st_value"] == addr]
        size = sym["st_size"]
        require(sym["st_info"]["type"] == "STT_FUNC" and size > 0, "symbol")
        candidate, target = read(addr, size), node.body(va)
        require(target == t.body(va) and t.fdes[va]["end"] == va+len(target), "target FDE")
        fn, = [f for f in funcs if f.name == name and len(f.body) == size and
               h.byte_progress.compare(f.body, candidate, f.relocations)["relocation_qualified"]]
        if va == 0x3d57fc0 and COLD:
            copies = sorted([s["st_value"], s["st_size"]] for s in symbols.get_symbol_by_name(name))
            require([n for _, n in copies] == [206, 209] and copies[1][0] == addr, "wrong ABI copy")
            require(read(copies[0][0]+8, 3) != candidate[8:11] == target[8:11], "argument control")
        elif va in UNEQUAL:
            require(size != len(target), "revisit failed candidate")
            mismatch[hex(va)] = dict(target=[va, len(target), sha(target)], linked=[addr, size, sha(candidate)],
                                     symbol=name, object=sha(fn.body), fields=fn.relocations, fde=t.fdes[va])
            if ROWS:
                mismatch[hex(va)].update(linked_hex=candidate.hex(), node_hex=target.hex())
            if va == 0x3d57fc0:
                choices = sorted([s["st_value"], s["st_size"]] for s in symbols.get_symbol_by_name(name))
                require([n for _, n in choices] == [206, 173] and choices[1][0] == addr, "I/O copy")
                # Pointer load versus value argument, then out-of-line Box drop.
                require(candidate[8:11] == target[8:11] == b"\x48\x8b\x07" and
                        read(choices[0][0]+8, 3) != target[8:11], "I/O argument")
                require(candidate[0x90] == 0xe8, "box helper")
                callee = ref(candidate, addr, 0x91)
                helper, = [s for s in symbols.iter_symbols() if s["st_value"] == callee and
                           "alloc..boxed..Box" in s.name and "4drop17h" in s.name]
                require(target[0xb3:0xb5] == b"\xff\x15" and
                        t.relative[ref(target, va, 0xb5)] == 0x635de30, "inlined deallocation")
                mismatch[hex(va)].update(copies=choices, helper=[callee, helper.name, helper["st_size"]],
                                         linked_hex=candidate.hex(), node_hex=target.hex())
            continue
        row = h.match(node, va, fn)
        require(row and row["consistent"], hex(va))
        # No first instruction byte may be hidden by a relocation.
        changed = bytes([target[0] ^ 1])+target[1:]
        require(not h.byte_progress.compare(fn.body, changed, fn.relocations)["relocation_qualified"],
                "changed entry")
        if t.fdes[va]["lsda"] is not None:
            obj = ELFFile(io.BytesIO(fn.obj.data))
            row["lsda_hex"] = obj.get_section_by_name(".gcc_except_table."+name).data().hex()
        row.update(linked_va=addr, linked_sha256=sha(candidate))
        if va == 0x3d57fc0:
            row["definitions"] = copies
        rows[hex(va)] = row
        for binding in row["bindings"]:
            off, symbol = binding["offset"], binding["symbol"]
            x, y = ref(target, va, off), ref(candidate, addr, off)
            if off in EDGES.get(va, {}):
                pointer = (va, off) == (0x3d48180, 0xaf)
                require(binding["kind"] == (2 if pointer else 4) and
                        (pointer or target[off-1] == (0xe9 if va == 0x3d580a0 else 0xe8)) and
                        hex(x) == binding["node"] and x == EDGES[va][off], "destination")
                for body, start, dest in [(target, va, x), (candidate, addr, y)]:
                    bad = bytearray(body)
                    bad[off] ^= 1
                    require(ref(bad, start, off) != dest, "displacement control")
                edges.append([va, off, x, addr, y])
                todo.append((x, y, symbol.removeprefix(".text.")))
            if symbol in IMPORTS:
                require(binding["kind"] == 9 and binding["slot"] == hex(x) and
                        IMPORTS[symbol] == t.relative[x] and imports[y] == symbol, "GOT")
                require(imports.get(y+1) != symbol and t.relative.get(x+1) != IMPORTS[symbol], "slot shift")
                slots.append([va, off, x, t.relative[x], y, symbol])
            if va == 0x3d48180 and off in (0x7c, 0xbb):
                literal = bytes.fromhex(binding["literal"])
                n = len(literal)
                require(n == (323 if off == 0x7c else 6) and
                        t.read(x, n) == literal == read(y, n) and read(y+1, n) != literal, "decoder data")
                data.append([x, y, n, sha(literal)])
            if va == 0x3d4a1f0 and off == 0x3a7:
                for reader, mapping, loc in [(read, relative, y), (t.read, t.relative, x)]:
                    length, line, col = struct.unpack("<QII", reader(loc+8, 16))
                    require(reader(mapping[loc], length).endswith(b"/src/db_iterator.rs") and
                            (line, col) == (109, 51), "scanner Location")
                    data.append([loc, length, line, col])
            if (va, off) in ((0x3d48180, 0x105), (0x3d580a0, 0xc)):
                expected = ([274]*2+[333]*3+[310]*2 if va == 0x3d48180 else [25]*2+[55]*3+[34]*2)
                for reader, start, table in [(read, addr, y), (t.read, va, x)]:
                    raw = reader(table, 28)

                    def decode(buf):
                        return [table+delta-start for delta in struct.unpack("<7i", buf)]

                    require(decode(raw) == expected and decode(reader(table+1, 28)) != expected, "jump table")
                    for k in range(7):
                        bad = bytearray(raw)
                        bad[4*k] ^= 1
                        require(decode(bad) != expected, "changed case")
                    data.append([start, table, raw.hex(), expected])
        if ITERATOR and va in (0x3d55df0, 0x46eccb0):
            row["teardown"] = teardown(fn, va, target, candidate, addr, slots)
            if va == 0x46eccb0:
                prefix = name.split(".llvm.")[0]
                choices = sorted([s["st_size"], s["st_value"]] for s in symbols.iter_symbols()
                                 if s.name.split(".llvm.")[0] == prefix)
                require(len(choices) == 2 and choices[0][0] == 58 and choices[1] == [93, addr],
                        "options copy")
                row["teardown"]["options_copies"] = choices
                row["teardown"]["unused_options_hex"] = read(choices[0][1], 58).hex()
    require(len(edges) == sum(map(len, EDGES.values())), "edge count")
    if ROWS:
        # Three cleanup calls, two target wrappers and only one linked probe body.
        a, b = [rows[hex(va)] for va in VECTORS]
        require(a["linked_va"] == b["linked_va"] and a["lsda_hex"] == b["lsda_hex"]
                and a["bindings"] == b["bindings"], "shared cleanup")
        require(len({row["linked_va"] for row in rows.values()}) == 17, "alias count")
    require(len(rows) == 14+int(COLD)+int(ITERATOR)+2*int(ROWS) and
            len(mismatch) == len(UNEQUAL)-int(COLD) and len(data) == 8, "coverage")
    require(len(slots) == (49 if ROWS else 45 if ITERATOR else 41 if COLD else 37) and {s[-1] for s in slots} == IMPORTS.keys(), "imports")
    revm.frames(t, elf, rows, linked)
    return dict(target=SHA, source_sha256=sha(source.encode()), commands=commands[:2]+commands[2]+commands[3:], rows=rows,
                row_sources={name: sha((p/name).read_bytes()) for name in ("rows.rs", "rowerror.rs")},
                mismatch=mismatch, edges=edges, slots=slots, data=data,
                dispatch=joined.dispatch(t, elf, rows["0x3c27d10"]))


if __name__ == "__main__":
    node, t = h.Node(), u.Target()
    this = sys.modules[__name__]

    def build():
        return revm.build(node, t, this, True, this)

    result = build()
    require(result == build(), "two-build drift")
    print(SHA)
    print("source", result["source_sha256"])
    for va, row in result["rows"].items():
        print(va, hex(row["linked_va"]), row["comparison"])
    for link in result["edges"]:
        print("edge", *map(hex, link))
    for va, diff in result["mismatch"].items():
        print("mismatch", va, diff["target"], diff["linked"])
    for item in ("slots", "data", "dispatch"):
        print(item, result[item])
    print("controls passed: changed entries, displacement edits, shifted GOT and data, altered tables")
    path = HERE/("rows.json" if ROWS else "iterator.json" if ITERATOR else "cold.json" if COLD else "scan.json")
    if "--record" in sys.argv:
        path.write_bytes(h.dump(result))
    require(path.read_bytes() == h.dump(result), "record drift")
