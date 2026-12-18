"""Check ABCI update, cleanup and DB reader call paths in one ThinLTO link."""
from pathlib import Path
import io
import shutil
import struct
import subprocess as sp
import sys
import tarfile
from tempfile import TemporaryDirectory
import tomllib

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items").resolve()
sys.path.insert(0, str(WORK/"RE-009-i3923-abci-lthash-bytecode"))
from link import c, h, u, SHA, require, sha, START, ENCODER, SLOW, SYMS

from verify import unwind_index, eh_frame_records

READERS = {0x3d48700: "9slot_read17h", 0x3d48830: "9code_read17h", 0x3d48970: "12account_read17h"}
KEYS = {0x3d47d20: "8slot_key17h", 0x3d47ec0: "8code_key17h", 0x3d48020: "8acct_key17h"}
PAIR = {0x3d102b0: c.ACCOUNT, 0x3d54580: 0x3d47d20}
CODE = WORK/"RE-009-i3923-abci-lthash-bytecode"
PRIOR = WORK/"RE-002-node115-tokio-revm-bytecode-arc"
W2 = WORK/"RE-002-node115-thinlto-wave2-census/w2b"
W3 = WORK/"RE-002-node115-thinlto-wave3-census/w3_alloy25"
BUILD = ("cargo +1.95.0 build --release --offline --locked -j2 --target x86_64-unknown-linux-gnu "
         "--manifest-path w2/Cargo.toml -p alloy-primitives -p bitvec -p once_cell -p serde")


def crates(p):
    require(sha((W2/"Cargo.lock").read_bytes()) ==
            "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7", "Wave 2 lock")
    lock = (W3/"Cargo.lock").read_bytes()
    require(sha(lock) == "e1816dc1d858037ab3d1ec08ceac4c05aa40065b36db2c2932586414fc230e22", "Wave 3 lock")
    packages = tomllib.loads(lock.decode())["package"]
    for name in ["revm-primitives", "revm-bytecode"]:
        row, = [r for r in packages if r["name"] == name and r["version"] == "43.0.0"]
        path, = Path.home().glob(f".cargo/registry/cache/index.crates.io-*/{name}-43.0.0.crate")
        require(sha(path.read_bytes()) == row["checksum"], name)
        with tarfile.open(path) as archive:
            archive.extractall(p, filter="data")
    shutil.copytree(W2, p/"w2", ignore=shutil.ignore_patterns("target"))
    sp.run(BUILD.split(), cwd=p, check=True)


def location(node, fn, row, target):
    field, = [f for f in row["bindings"] if f["kind"] == 2]
    require(field["node"] == hex(target), "Location VA")
    index, = [i for i, sec in enumerate(fn.obj.secs) if sec["name"] == field["symbol"]]
    ref, = h.fields_of(fn.obj, index)
    require((ref["offset"], ref["kind"]) == (0, 1), "Location path pointer")
    size, line, col = struct.unpack_from("<QII", fn.obj.read(index), 8)
    size2, line2, col2 = struct.unpack_from("<QII", node.read(target, 24), 8)
    start = ref["value"] + ref["addend"]
    require(0 <= start <= len(fn.obj.read(ref["section"])) - size, "path range")
    path = fn.obj.read(ref["section"])[start:start+size]
    other = node.read(node.pointers[target], size2)
    require(path.endswith(b"revm-bytecode-43.0.0/src/bytecode/mod.rs") and
            other.endswith(b"z_vendor/revm-bytecode/src/bytecode/mod.rs") and
            (line, col) == (line2, col2) == (342, 25), "source attribution")
    return [target, line, col, size, size2]


def frames(t, elf, rows, linked):
    """Compare the linked FDE at each called address, including both local drops."""
    sections, index = unwind_index(linked)
    _, fdes = eh_frame_records(linked, sections)
    indexed = {(r["start"], r["fde"]) for r in index}
    relative = {r["r_offset"]: r["r_addend"] for r in
                elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 8}
    personality, = elf.get_section_by_name(".symtab").get_symbol_by_name("rust_eh_personality")

    def read(addr, size):
        sec, = [s for s in sections if s["flags"] & 2 and s["address"] <= addr and
                addr + size <= s["address"] + s["size"]]
        pos = sec["offset"] + addr - sec["address"]
        return linked[pos:pos+size]

    def entry(reader, addr):
        return reader(addr, 4 + int.from_bytes(reader(addr, 4), "little"))

    def slot(cie, addr):
        return addr + 19 + struct.unpack_from("<i", cie, 19)[0]

    for row in rows.values():
        src, = [f for f in fdes if f["start"] == row["linked_va"]]
        dst = t.fdes[row["start"]]
        require((src["start"], src["fde"]) in indexed and
                src["end"] - src["start"] == dst["end"] - dst["start"], "linked extent")
        a, b = entry(read, src["cie"]), entry(t.read, dst["cie"])
        x, y = entry(read, src["fde"]), entry(t.read, dst["fde"])
        evidence = dict(probe=src, target=dst, probe_cie=a.hex(), target_cie=b.hex(),
                        probe_fde=x.hex(), target_fde=y.hex())
        if dst["lsda"] is None:
            require(src["lsda"] is None and a == b and x[16] == y[16] == 0, "plain CIE")
        else:
            require(src["lsda"] is not None and x[16] == y[16] == 4 and
                    a[:19]+a[23:] == b[:19]+b[23:], "exception CIE")
            ps, ts = slot(a, src["cie"]), slot(b, dst["cie"])
            require(relative[ps] == personality["st_value"] and t.relative[ts] == 0x5cad7b0,
                    "personality pointer")
            lsda = bytes.fromhex(row["lsda_hex"])
            require(read(src["lsda"], len(lsda)) == lsda == t.read(dst["lsda"], len(lsda)), "LSDA")
            evidence.update(probe_personality=[ps, relative[ps]], target_personality=[ts, t.relative[ts]])
            x, y = x[:17]+x[21:], y[:17]+y[21:]
        require(x[12:].rstrip(b"\0") == y[12:].rstrip(b"\0"), "linked CFI")
        row["unwind"] = evidence


def option_data(t, elf, rows, code):
    """Compare linked error data through PC-relative operands and the Location relocation."""
    relative = {r["r_offset"]: r["r_addend"] for r in
                elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 8}

    def read(addr, size):
        sec, = [s for s in elf.iter_sections() if s["sh_flags"] & 2 and s["sh_addr"] <= addr and
                addr + size <= s["sh_addr"] + s["sh_size"]]
        start = addr - sec["sh_addr"]
        return sec.data()[start:start+size]

    def resolve(va, off, destination):
        row = rows[hex(va)]
        ref, = [f for f in row["bindings"] if f["offset"] == off]
        require(ref["kind"] == 2 and ref["node"] == hex(destination), "data relocation")
        def address(start, body):
            return start + off + 4 + struct.unpack_from("<i", body, off)[0]

        require(address(va, t.body(va)) == destination, "node data displacement")
        return address(row["linked_va"], code[va])

    for va, off, dest, length, imm in [(0x3d5e960, 245, 0x7bd742, 152, 250),
                                       (0x3d5eba0, 282, 0x94440f, 38, 294)]:
        pointer = resolve(va, off, dest)
        require(all(struct.unpack_from("<I", body, imm)[0] == length
                    for body in [code[va], t.body(va)]), "literal length")
        literal = t.read(dest, length)
        require(read(pointer, length) == literal and read(pointer+1, length) != literal, "option text")
        rows[hex(va)]["error_literal"] = dict(target=dest, probe=pointer, size=length, sha256=sha(literal))

    destination = 0x64c0f18
    probe = resolve(0x3d5eba0, 289, destination)
    for addr, reader, mapping, suffix in [
        (probe, read, relative, b"rocksdb-0.21.0/src/db_options.rs"),
        (destination, t.read, t.relative, b"z_vendor/rocksdb/src/db_options.rs"),
    ]:
        size, line, col = struct.unpack("<QII", reader(addr+8, 16))
        require((line, col) == (3195, 9) and reader(mapping[addr], size).endswith(suffix), "options Location")
    rows["0x3d5eba0"]["panic_location"] = dict(target=destination, probe=probe, line=3195, column=9)


def imports(t, elf, rows, code, integrated):
    """Check the named C imports used by both paths through the table."""
    targets = {
        "rocksdb_pinnableslice_value": 0x5d35050, "rocksdb_pinnableslice_destroy": 0x5d35010,
        "rocksdb_writebatch_create": 0x5d34a00, "rocksdb_writebatch_delete": 0x5d34ac0,
        "rocksdb_writebatch_count": 0x5d34a40, "rocksdb_writebatch_destroy": 0x5d3a910,
        "sdallocx": 0x635de30,
        "rocksdb_readoptions_create": 0x5d34c90, "rocksdb_get_pinned": 0x5d34e40,
        "rocksdb_readoptions_destroy": 0x5d34d20, "rocksdb_writeoptions_create": 0x5d34d60,
        "rocksdb_write": 0x5d34410, "rocksdb_writeoptions_destroy": 0x5d34da0,
    }
    syms = elf.get_section_by_name(".dynsym")
    glob = {r["r_offset"]: syms.get_symbol(r["r_info_sym"]).name
            for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_info_type"] == 6 and r["r_addend"] == 0}
    counts = {**dict.fromkeys(READERS, 4), **dict.fromkeys(PAIR, 2), 0x3d4c310: 9, 0x3d4c6a0: 9}
    if integrated:
        counts.update({0x3d5e960: 5, 0x3d5eba0: 7, 0x3d59410: 3})
    for va, count in counts.items():
        row = rows[hex(va)]
        checked = []
        for b in row["bindings"]:
            if b["symbol"] not in targets:
                continue
            off = b["offset"]
            slot = row["linked_va"] + off + 4 + struct.unpack_from("<i", code[va], off)[0]
            require(code[va][off-2:off] in (b"\xff\x15", b"\xff\x25") and
                    glob[slot] == b["symbol"] and t.relative[int(b["slot"], 16)] ==
                    int(b["node"], 16) == targets[b["symbol"]], "import binding")
            require(glob.get(slot ^ 1) != b["symbol"], "shifted import")
            checked.append([off, slot, b["symbol"]])
        require(len(checked) == count, "import count")
        row["probe_imports"] = checked


PINS = {0x3d5e960: "10get_pinned17h", 0x3d5eba0: "5write17h", 0x3d59410: "ReadOptions"}
DELETES = {0x3d4c310: "13erase_account17h", 0x3d4c6a0: "10erase_slot17h"}


def inspect(p, node, t, integrated=False):
    paths = [path for pattern in ("linked.linked*", "linked.blake3*", "linked.revm_bytecode*")
             for path in p.glob(pattern+".rcgu.o")]
    funcs = h.functions(paths, "", strict=False)
    with (p/"linked").open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        symbols = elf.get_section_by_name(".symtab")
        rows, addresses, code = {}, {}, {}
        selectors = {**SYMS, **READERS, **KEYS, 0x3d54580: "drop_in_place", **DELETES, SLOW: "9drop_slow17h"}
        if integrated:
            selectors.update(PINS)
        for va, token in selectors.items():
            require(t.fdes[va]["end"] == va + len(node.body(va)) and t.body(va) == node.body(va), "extent")
            fn, = [f for f in funcs if token in f.name and len(f.body) == len(node.body(va))]
            row = h.match(node, va, fn)
            require(row and row["consistent"], hex(va))
            if va in [START, SLOW]:
                require(fn.body == ((CODE if va == START else PRIOR)/"body.bin").read_bytes(), hex(va))
            if va in [START, ENCODER]:
                row["location"] = location(node, fn, row, 0x6478270 if va == START else 0x646ec98)
            if t.fdes[va]["lsda"] is not None:
                obj = ELFFile(io.BytesIO(fn.obj.data))
                section = obj.get_section_by_name(".gcc_except_table."+fn.name)
                require(section and section.data_size, "object LSDA")
                row["lsda_hex"] = section.data().hex()
            choices = symbols.get_symbol_by_name(fn.name)
            if va in PAIR:
                caller = PAIR[va]
                require(len(choices) == 2 and all(sym["st_size"] == 48 and
                        sym["st_info"]["type"] == "STT_FUNC" for sym in choices), "cleanup copies")
                require([(b["symbol"], b["node"], b["slot"]) for b in row["bindings"]] ==
                        [("sdallocx", "0x635de30", "0x64df4a0")]*2, "cleanup deallocator")
                ref, = [b for b in rows[hex(caller)]["bindings"] if b["node"] == hex(va)]
                off = ref["offset"]
                called = addresses[caller]+off+4+struct.unpack_from("<i", code[caller], off)[0]
                row["definitions"] = sorted([s["st_value"], s["st_size"]] for s in choices)
                sym, = [s for s in choices if s["st_value"] == called]
            else:
                sym, = choices
            addr = sym["st_value"]
            i = addr-text["sh_addr"]
            data = text.data()[i:i+sym["st_size"]]
            require(h.byte_progress.compare(fn.body, data, fn.relocations)["relocation_qualified"],
                    "linked body changed")
            addresses[va], code[va] = addr, data
            row.update(linked_va=addr, linked_sha256=sha(data))
            rows[hex(va)] = row
        frames(t, elf, rows, (p/"linked").read_bytes())
        imports(t, elf, rows, code, integrated)
        if integrated:
            option_data(t, elf, rows, code)
        left, right = PAIR
        require(addresses[left] != addresses[right] and
                rows[hex(left)]["definitions"] == rows[hex(right)]["definitions"], "cleanup split")
        calls = c.links(elf, rows, addresses, code)
        require(len(calls) == (66 if integrated else 60) and [a for a,b,_,_ in calls if b == SLOW] ==
                [0x3c28bfe, 0x3c28d30, 0x3c28d65], "slow paths")
        swapped = {**addresses, left: addresses[right], right: addresses[left]}
        try:
            c.links(elf, rows, swapped, code)
        except ValueError as error:
            require(str(error) == "wrong linked call", "unexpected failure")
        else:
            raise ValueError("accepted swapped cleanup")
        return calls, rows


def build(node, t, backend=None, integrated=False, batch=None):
    part = (CODE/"code.rs").read_text().replace("fn change(", "fn change_code(")
    part = part.replace("use layout::Code;", "use revm_bytecode::Bytecode as Code;")
    part = part.replace("ext_code_entry(k, v)", "[k.to_vec(), (*v).original().to_vec()].concat()")
    part = part.replace(".original()", ".original_byte_slice()")
    source = (c.inputs()+part).replace("change as", "change_code as *const (), code_entry as *const (), change as")
    for name in ("slot_read", "account_read", "code_read", "erase_account", "erase_slot"):
        i = source.index("#[inline(never)]\nunsafe fn "+name+"(")
        j = source.index("#[inline(never)]", i+1)
        source = source[:i] + source[j:]
    source += (HERE/("readers.rs" if backend is None else "rocks.rs")).read_text()
    source = source.replace("change_code as", "slot_key as *const (), acct_key as *const (), code_key as *const (), "
                            "slot_read as *const (), account_read as *const (), "
                            "code_read as *const (), change_code as")
    if backend:
        source = source.replace("slot_key as *const (),", "write as *const (), get as *const (), slot_key as *const (),")
    if integrated:
        source = source.replace("prefix.clone()", "copy_prefix(prefix)")
        source = source.replace("std::array::from_fn(|i| k[i])", "k.map(|b| b)")
        source = source.replace("many as *const (),", "many as *const (), copy_prefix as *const (), reserve_slots as *const (),")
        source += (HERE/"prefix.rs").read_text()
    if batch:
        source = batch.model(source)
    with TemporaryDirectory(dir="work") as path:
        p = Path(path)
        crates(p)
        for f in ["Cargo.lock", "Cargo.toml"]:
            shutil.copy(c.HERE/f, p/f)
        (p/"linked.rs").write_text(source)
        (p/"allocator.rs").write_text(u.lt.PROBE.read_text().split("use std::io::")[0])
        sp.run(c.CARGO.split(), cwd=p, check=True)
        deps = "w2/target/x86_64-unknown-linux-gnu/release/deps"

        def lib(name):
            item, = (p/deps).glob(f"lib{name}-*.rlib")
            return str(item.relative_to(p))

        search = ["-L", "dependency="+deps, "-L", "dependency=w2/target/release/deps", "-L", "dependency=."]
        common = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes", *search,
                  "--cfg", 'feature="std"', "--cfg", 'feature="serde"', "-Clinker-plugin-lto",
                  "--crate-type=lib", "--extern", "serde="+lib("serde")]
        bdeps = Path("target/release/deps")
        blake, = (p/bdeps).glob("libblake3-*.rlib")
        commands = [
            common + ["--crate-name", "revm_primitives", "--extern", "once_cell="+lib("once_cell"),
                      "--extern", "alloy_primitives="+lib("alloy_primitives"), "revm-primitives-43.0.0/src/lib.rs"],
            common + ["-Copt-level=2", "--crate-name", "revm_bytecode", "--extern", "primitives=librevm_primitives.rlib",
                      "--extern", "bitvec="+lib("bitvec"), "revm-bytecode-43.0.0/src/lib.rs"],
            c.CMD.format(lib=bdeps/blake.name, deps=bdeps).split() + search +
            ["--extern", "revm_bytecode=librevm_bytecode.rlib"],
        ]
        if backend:
            db_build = backend.configure(p, commands)
        for cmd in commands:
            sp.run(cmd, cwd=p, check=True)
        if batch:
            return batch.compare(p, node, t, source, [BUILD.split(), c.CARGO.split(), db_build, *commands])
        if integrated:
            calls, rows = inspect(p, node, t, True)
            return dict(target=SHA, source_sha256=sha(source.encode()), calls=calls, rows=rows,
                        commands=[BUILD.split(), c.CARGO.split(), db_build, *commands])
        if backend:
            return backend.compare(p, node, t, source, [BUILD.split(), c.CARGO.split(), db_build, *commands])
        calls, rows = inspect(p, node, t)
        return dict(target=SHA, source_sha256=sha(source.encode()), commands=[BUILD.split(), c.CARGO.split(), *commands],
                    calls=calls, rows=rows)


def graph(integrated):
    c.GRAPH[START] = [ENCODER, c.XOF, SLOW, ENCODER, c.XOF, SLOW, SLOW]
    c.GRAPH[ENCODER] = [0x3d9e820, 0x3d102b0]
    for reader, callers in [(0x3d48700, [0x3c287d0, 0x3c27a20]), (0x3d48830, [START]),
                            (0x3d48970, [c.START, 0x3c27ba0])]:
        for caller in callers:
            c.GRAPH[caller] = [reader] + c.GRAPH[caller]
        c.GRAPH[reader] = [0x3d9e820]
    for reader, key in zip(READERS, KEYS, strict=True):
        c.GRAPH[reader].insert(0, key)
        c.GRAPH[reader].append(0x3d54580)
        c.GRAPH[key] = [0x3d9e820, 0x3d54580]
    for caller, dest, key in [(0x3c27a20, 0x3d4c6a0, 0x3d47d20), (0x3c27ba0, 0x3d4c310, 0x3d48020)]:
        c.GRAPH[caller].append(dest)
        c.GRAPH[dest] = [key, 0x3d9e820, 0x3d54580]
    if integrated:
        for caller in READERS:
            c.GRAPH[caller].insert(2, 0x3d5e960)
        for caller in DELETES:
            c.GRAPH[caller].insert(2, 0x3d5eba0)
        c.GRAPH[0x3d5e960] = [0x3d59410]


if __name__ == "__main__":
    integrated = "--rocks" in sys.argv
    backend = None
    if integrated:
        import backend
    node, t = h.Node(), u.Target()
    graph(integrated)
    result = build(node, t, backend, integrated)
    print(SHA, flush=True)
    require(result == build(node, t, backend, integrated), "link drift")
    for k, row in result["rows"].items():
        print(k, row["comparison"], row.get("location", "none"))
    rows = list(result["rows"].values())
    tables = [bytes.fromhex(row["lsda_hex"]) for row in rows if "lsda_hex" in row]
    print(len(rows), "linked FDEs, CIE and CFI checked,", len(tables), "LSDAs,", sum(map(len, tables)), "bytes")
    print(sum(len(r.get("probe_imports", [])) for r in rows), "GLOB_DAT references checked")
    for call in result["calls"]:
        print("target and probe", *map(hex, call))
    print(len(result["calls"]), "linked displacement edits and swapped cleanup rejected")
    record = HERE/("integrated.json" if integrated else "revm.json")
    if "--record" in sys.argv:
        record.write_bytes(h.dump(result))
    require(record.read_bytes() == h.dump(result), "record drift")
