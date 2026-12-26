"""Check node #115 singleton registration and release against the shared Rust token."""
import argparse
from copy import copy
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
cal = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-calendar-parse/verify.py"))
bucket = cal["shared"]
from bole_rate115 import SHA256, load_image
from byte_progress import require
from elf_index import sections

Build, read_at, symbol = (bucket[k] for k in ("Build", "read_at", "code_symbol"))
STRICT, RELEASE, GUARD = 0x1560e30, 0x1570bf0, 0x1569a40
INSERT, REMOVE, LOCK = 0x153a130, 0x153aa70, 0x64ffe60
GOT = {
    0x64df480: (0x6355830, "_rjem_malloc"),
    0x64df498: (0x141e264, "handle_error"),
    0x64df4a0: (0x635de30, "_rjem_sdallocx"),
    0x64df4c0: (0x1680cab, "panic_in_cleanup"),
    0x64df6b8: (0x1680e80, "panic_fmt"),
    0x64df6e8: (0x141e3a0, "format_inner"),
    0x64e01f8: (0x5bb59d0, "RawMutex9lock_slow"),
    0x64e0f38: (0x5bb5650, "RawMutex11unlock_slow"),
}
METHODS = {GUARD: "MutexGuard", INSERT: "6insert17h", REMOVE: "6remove17h",
           0x156e5a0: "12insert_entry", 0x156eeb0: "9remove_kv",
           0x15ebba0: "$RF$T$u20$as$u20$core..fmt..Display", 0x155c6e0: "7Display3fmt"}
TEXT = {0x440f12: b'\xc0\x02::\xc0\0', 0x43777f: b'\x1bSingleton already created: \xc0\0',
        0x44f190: b'\x19Singleton never created: \xc0\0'}
LOC = {0x63fe438: (STRICT, 12), 0x63fe408: (RELEASE, 46)}


def units(directory):
    funcs = {}
    for path in sorted(directory.glob("park.*.rcgu.o")):
        if not path.name.startswith(("park.park.", "park.parking_lot-", "park.alloc-", "park.core-")):
            continue
        raw = path.read_bytes()
        obj = Build(raw)
        obj.bss = {s["name"]: s["size"] for s in sections(raw) if s["type"] == 8}
        for n, sec, _ in obj.symbols:
            if sec and n in obj.functions:
                funcs[n] = (obj, sec)
    return funcs


EXPECTED_CARGO_TOML_EXACT = ['[workspace]', '', '[package]', 'name = "registration-probe"', 'version = "0.1.0"', 'edition = "2024"', 'license = "MIT"', 'publish = false', '', '[[bin]]', 'name = "registration-probe"', 'path = "main.rs"', '', '[dependencies]', 'parking_lot = "=0.12.3"', 'tikv-jemallocator = "=0.6.0"', '', '[profile.release]', 'overflow-checks = true', 'lto = "thin"']

def cargo_toml_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CARGO_TOML_EXACT else 'Cargo.toml'

EXPECTED_MAIN_RS_EXACT = ['#![forbid(unsafe_code)]', 'use parking_lot::{Mutex, MutexGuard};', 'use std::collections::BTreeSet;', 'use std::hint::black_box;', 'include!("../../../src/node115-base/src/registration/token.rs");', '', '#[global_allocator]', 'static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', 'static NAMES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());', '#[inline(always)]', "fn names() -> MutexGuard<'static, BTreeSet<String>> {", '    NAMES.lock()', '}', '', 'fn main() {', '    // Retain guard cleanup for both a supplied lock and the global set.', '    fn require_name(lock: &Mutex<BTreeSet<String>>, name: &str) {', '        assert!(lock.lock().contains(name));', '    }', '    black_box(require_name as *const ());', '    black_box(Registration::strict as *const ());', '    black_box(Registration::with_fallback::<fn() -> u64> as *const ());', '    black_box(std::ptr::drop_in_place::<Registration> as *const ());', '    black_box(BTreeSet::<String>::insert as *const ());', '    black_box(BTreeSet::<String>::remove::<String> as *const ());', '}']

def main_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_MAIN_RS_EXACT else 'main.rs'


def verify(image, funcs):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if cargo_toml_exact_mismatch(open(_exact_dir / 'Cargo.toml').read().splitlines()):
        raise AssertionError('Cargo.toml exact mismatch')
    if main_rs_exact_mismatch(open(_exact_dir / 'main.rs').read().splitlines()):
        raise AssertionError('main.rs exact mismatch')
    def unique(fragment):
        name, = [n for n in funcs if fragment in n and "drop_in_place" not in n]
        return name
    roots = {STRICT: unique("Registration6strict17h"), RELEASE: unique("Registration$u20$as")}
    bss = image.named[".bss"]
    require(bss["type"] == 8 and bss["address"] <= LOCK <= bss["address"] + bss["size"] - 32
            and all(LOCK+p not in image.relative() for p in range(0, 32, 8)), "target lock storage")
    records, checks, code = [], [], bytearray()
    cell = None
    for start in (STRICT, RELEASE, GUARD, INSERT, REMOVE):
        name = roots[start]
        row, body = cal["body_record"](image, start, name, funcs)
        require(row["comparison"] and row["comparison"]["relocation_qualified"], f"body {start:#x}")
        obj, section = funcs[name]
        bindings = []
        for pos, kind, add, (n, sec, val) in obj.operands(section):
            dest = cal["disp"](image, start+pos)
            label = symbol(obj, n, sec)
            edge = dict(offset=pos, kind=kind, addend=add, destination=dest)
            bindings.append(edge)
            if kind == 2 and sec in obj.bss:
                require(dest in (LOCK, LOCK+8) and "5NAMES" in sec and obj.bss.get(sec) == 32 and val == 0
                        and dest == LOCK+add+4, "shared cell")
                if cell is None:
                    cell = obj, sec
                require(cell == (obj, sec), "unshared lock")
                edge["field"] = "mutex" if dest == LOCK else "tree"
                continue
            require(add == -4 and kind in (2, 4, 9), "ELF field")
            if kind == 2 and dest in TEXT:
                literal = TEXT[dest]
                require(obj.data[sec][val:val+len(literal)] == read_at(image, dest, len(literal))
                        == literal, "template")
                edge["literal"] = literal.hex()
                continue
            if kind == 2 and dest in LOC:
                parent, line = LOC[dest]
                require(parent == start and image.location(dest, image.relative()) ==
                        ("base/src/singleton_set.rs", line, 13), "panic site")
                loc = cal["location"](image, dest, obj, sec, val, {})
                require(loc["source"][0].endswith("registration/token.rs"), "source location")
                edge["location"] = loc
                continue
            edge["symbol"] = bucket["symbol_label"](label)
            if dest in (0x64df508, 0x64dfb50):
                expected = "memcpy" if dest == 0x64df508 else "memcmp"
                require(kind == 9 and label == cal["imported_data_symbol"](image, dest) == expected, "import")
                continue
            if dest == 0x63f0a50:
                require(kind == 4 and bucket["plt_import"](image, dest) == label == "_Unwind_Resume", "unwind")
                continue
            if kind == 9:
                address, fragment = GOT[dest]
                require(image.relative()[dest] == address and fragment in label, "GOT")
                edge["resolved"] = address
            else:
                address = dest
                require(METHODS[address] in label and kind == (2 if address in (0x15ebba0, 0x155c6e0) else 4),
                        "direct method")
            require(roots.setdefault(address, label) == label, "inconsistent callee")
        require(len(bindings) == len(row["relocations"]), "unbound reference")
        row.update(source_offset=len(code), dependency={GUARD: "rust-core", INSERT: "rust-alloc",
                   REMOVE: "rust-alloc"}.get(start), bindings=bindings)
        (checks if start in (INSERT, REMOVE) else records).append(row)
        code.extend(body)
    # The lock slow path has a TLS relocation outside the comparator's field
    # types. Keep its entire unmatched section without defining a new mask.
    addr = 0x5bb59d0
    lock = roots[addr]
    (obj, sec), = [(obj, sec) for obj in {o for o, _ in funcs.values()}
                   for name, sec, value in obj.symbols
                   if name == lock and sec.startswith(".text") and value == 0]
    end = image.exact_fde(addr)[1]
    gaps = [dict(start=addr, end=end, symbol=lock, source_size=len(obj.data[sec]),
                 source_hex=obj.data[sec].hex(), target_hex=read_at(image, addr, end-addr).hex(),
                 relocations=[[p, k, add] for p, k, add, _ in obj.operands(sec)])]
    for addr in [0x5bb5650, 0x15ebba0, 0x155c6e0, 0x156e5a0, 0x156eeb0]:
        row, _ = cal["body_record"](image, addr, roots[addr], funcs)
        if row["comparison"] and row["comparison"]["relocation_qualified"]:
            checks.append(row)
        else:
            gaps.append(row)
    alt, _ = cal["body_record"](image, 0x1560ab0, unique("13with_fallback17h"), funcs)
    gaps.append(alt)
    return dict(target_sha256=SHA256, records=records, rechecked=checks, unmatched=gaps), code


def controls(image, funcs):
    for addr, reason in [(STRICT, "body"), (RELEASE, "body"), (GUARD, "body"),
                         (0x440f14, "template"), (0x437780, "template"), (0x44f191, "template"),
                         (0x63fe448, "panic site"), (0x64e01f8, "GOT"), (0x64e0f38, "GOT"),
                         (STRICT+142, "shared cell")]:
        changed = copy(image)
        if addr in image.relative():
            changed.relative_map = image.relative().copy()
            changed.relative_map[addr] = 0
        else:
            changed.blob = bytearray(image.blob)
            changed.blob[image.offset(addr)] ^= 8 if addr == STRICT+142 else 1
        try:
            verify(changed, funcs)
        except ValueError as exc:
            require(reason in str(exc), str(exc))
        else:
            raise ValueError(f"accepted mutation {addr:#x}")
        print(f"Rejected mutation at {addr:#x} ({reason}).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image()
    funcs = units(args.directory)
    report, body = verify(image, funcs)
    for group, rows in report.items():
        if group == "target_sha256":
            continue
        for row in rows:
            print(group, hex(row["start"]), row["source_size"], "rebuilt bytes vs",
                  row["end"]-row["start"], "target bytes,", len(row["relocations"]), "references")
    controls(image, funcs)
    for filename, content in [("records.json", json.dumps(report, indent=2)+"\n"),
                              ("rebuilt.hex", body.hex()+"\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
