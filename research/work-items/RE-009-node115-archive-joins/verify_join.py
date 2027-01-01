"""RE-009. Check #115 archive point poll, cleanups, diagnostics and caller guards."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, import_name, load_image, relative, require, sha, signed
from bole_rate115 import Image

POINT, DISPLAY, JOIN = 0x2a191e0, 0x16940b0, 0x29b0880
DPOINT, DRANGE, DREADER = 0x29e6c90, 0x29e7380, 0x29f5570
IPOINT, IRANGE = 0x29ec2f0, 0x29ec150
FORMAT, MESSAGE = 0x2a02770, 0x2a02070
FREE = (0x64df4a0, 0x635de30, "_rjem_sdallocx")
SLOW = (0x64e20f0, 0x1697b60, "9drop_slow")
UNWIND = (0x63f0a50, None, "_Unwind_Resume")
PANIC = (0x64df4c0, 0x1680cab, "panic_in_cleanup")
POISON = (0x64e1360, 0x1681e80, "panic_const_async_fn_resumed_panic")
DONE = (0x64e1368, 0x1681e60, "panic_const_async_fn_resumed")
COPY = (0x64df508, "memcpy", "memcpy")
ALLOC_FMT = (0x64df6e8, 0x141e3a0, "format_inner")
OUTER = {60: FREE, 80: SLOW, 102: FREE, 132: SLOW, 191: FREE, 223: FREE, 231: UNWIND}
INNER = {65: FREE, 89: SLOW}
FMT_REF = "core..fmt..Display"
BASE = b"base/src/lu.rs"
READER = b"db/src/block_reader.rs"
LOCATIONS = {
    0x6443d58: (BASE, 116, 5), 0x6443d70: (BASE, 111, 16),
    0x6445180: (READER, 27, 70), 0x6445168: (READER, 45, 114),
    0x644ab80: (READER, 29, 26), 0x6444f08: (b"evm_rpc/src/evm_store.rs", 465, 39),
}
STRINGS = {
    0x43f12f: b"\xc0\x13 BlockReader::block\0",
    0x449dde: b"\xc0\x23 BlockReader::range_query_inclusive\0",
    0x4304a5: b"\xc0\x02: \xc0\0",
    0x44112c: b"\x16invalid block height: \xc0\0",
    0x43ef2c: b"\x20could not deserialize db value: \xc0\0",
    0x431809: b"\x1bTokio spawn_blocking join: \xc0\0",
    0x447e15: b"\x10rocks db error: \xc0\0",
    0x44e538: b"\x0aMore than \xc0\x23 archived blocks queried in one day\0",
}
TABLES = {
    0x6012fc: (0x2e, 0x313, 0x306, 0x107),
    0x60130c: (0x129, 0x32f, 0x320, 0x17d),
    0x47b390: (0x1b, 0xf3, 0x87, 0xbd, 0x51),
}
NAME = b"evm_archive_block"
EDGES = {
    POINT: {
        33: (0x6012fc, "data", ".rodata."), 99: (0x6445158, "data", ".Lanon."),
        111: (0x24a7c50, "fn", FMT_REF), 123: (0x43f12f, "data", ".Lanon."),
        142: ALLOC_FMT, 284: (0x60130c, "data", ".rodata."),
        357: (0x6443d58, "data", ".Lanon."), 367: (0x2b3ddb0, None, "14spawn_blocking"),
        400: (0x2e4b3d0, None, "JoinHandle"), 511: COPY,
        599: (JOIN, None, "10join_error"), 659: COPY, 697: FREE, 744: COPY,
        777: (0x6445180, "data", ".Lanon."), 783: POISON,
        790: (0x6445180, "data", ".Lanon."), 796: DONE,
        803: (0x6443d70, "data", ".Lanon."), 809: POISON,
        818: (0x6443d70, "data", ".Lanon."), 824: DONE,
        851: (DREADER, None, "reader..BlockReader"), 915: (IPOINT, None, "async_reader..background"),
        936: FREE, 951: UNWIND, 957: PANIC, 963: PANIC,
    },
    DPOINT: OUTER, DRANGE: OUTER, IPOINT: INNER, IRANGE: INNER,
    DREADER: {20: FREE, 44: SLOW},
    FORMAT: {26: ALLOC_FMT, 34: (0x2a02000, None, "3msg"), 54: (MESSAGE, None, "3msg")},
    MESSAGE: {23: (0x64e00b8, 0x5c8afb0, "Backtrace7capture"), 37: (0x2a02480, None, "9construct")},
    DISPLAY: {14: (0x47b390, "data", "ReaderError")},
}
for i, (handler, literal) in enumerate([(0x1699b10, 0x44112c), (0x1696d50, 0x43ef2c),
                                        (0x1695cd0, 0x431809), (0x1698d10, 0x447e15),
                                        (0x1699b10, 0x44e538)]):
    EDGES[DISPLAY][42+i*54] = (handler, "fn", FMT_REF)
    EDGES[DISPLAY][61+i*54] = (literal, "data", ".Lanon.")
    EDGES[DISPLAY][72+i*54] = (0x64df6f0, 0x1680500, "3fmt5write")

ROLES = {
    POINT: ("BlockReader point future", "async_reader5block28_"),
    DPOINT: ("Drop point future", "async_reader..block$LT$"),
    DRANGE: ("Drop range future", "async_reader..range_query_inclusive"),
    IPOINT: ("Drop point join future", "async_reader..background"),
    IRANGE: ("Drop range join future", "async_reader..background"),
    DREADER: ("Drop archive reader", "reader..BlockReader"),
    FORMAT: ("Format blocking task diagnostic", "10format_err"),
    MESSAGE: ("Wrap literal blocking task diagnostic", "3msg"),
    DISPLAY: ("BlockReaderError display recheck", "ReaderError$u20$as$u20$core..fmt..Display"),
}


def destination(image, start, off):
    return start+off+4+signed(at(image, start+off, 4))


def data_check(image, address, reference, start):
    if reference in TABLES:
        for i, offset in enumerate(TABLES[reference]):
            require(address+signed(at(image, address+4*i, 4)) == start+offset, "dispatch table")
    elif reference in STRINGS:
        raw = STRINGS[reference]
        require(at(image, address, len(raw)) == raw, "format string")
    elif reference == 0x6445158:
        require(at(image, image.relative()[address], len(NAME)) == NAME and
                at(image, address+8, 8) == struct.pack("<Q", len(NAME)), "archive label")
    else:
        size, line, column = struct.unpack("<QII", at(image, address+8, 16))
        path = at(image, image.relative()[address], size)
        if image is target:
            require((path, line, column) == LOCATIONS[reference], "target caller")
        else:
            require(path.endswith(b"async_reader.rs") and line and column, "reconstruction caller")


def compare_body(addr, raw, code, masks):
    result = compare(code, raw, masks)
    require(result["relocation_qualified"], "body")
    for off, (dest, _, _) in EDGES[addr].items():
        require(addr+off+4+signed(raw, off) == dest, "changed destination")
    return result


def collect(binary):
    linked = Image(binary.read_bytes())
    deps = binary.parent / "deps"
    stem, = [p.name for p in deps.glob("block_join-*") if p.samefile(binary)]
    live, names = {}, {}
    for row in subprocess.check_output(["nm", "-S", binary], text=True).splitlines():
        if len(row.split()) == 4:
            pos, size, _, name = row.split()
            live.setdefault(name, {})[int(pos, 16)] = int(size, 16)
            names.setdefault(int(pos, 16), set()).add(name)
    functions = {}
    for f in sorted(deps.glob(stem+".block_join.*.o")):
        blob = f.read_bytes()
        if not blob.startswith(b"\x7fELF"):
            continue
        obj = Object(blob)
        for section, (name, code, rels) in obj.functions.items():
            if name not in live:
                continue
            masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
            edges = {off: (k, a, label) for off, k, a, (label, _, _) in obj.edges(section)}
            for addr, size in live[name].items():
                if size == len(code) and compare(code, at(linked, addr, size), masks)["relocation_qualified"]:
                    functions[addr] = (name, code, masks, edges)

    def source(va):
        name, code, masks, edges = functions[va]
        size = live[name][va]
        require(len(code) == size and linked.exact_fde(va) == (va, va+size), "live extent")
        require(compare(code, at(linked, va, size), masks)["relocation_qualified"], "live code")
        return name, code, masks, edges

    chosen = {}
    rows, bodies = [], bytearray()
    for addr, (role, fragment) in ROLES.items():
        _, end = target.exact_fde(addr)
        raw = at(target, addr, end-addr)
        candidates = [va for va, (name, code, masks, _) in functions.items()
                      if fragment in name and len(code) == len(raw)
                      and compare(code, raw, masks)["relocation_qualified"]]
        va = chosen.get(addr, min(candidates, default=None))
        require(va in candidates, f"source {addr:#x}")
        name, code, masks, edges = source(va)
        require(set(edges) == set(EDGES[addr]) == {r["offset"] for r in masks}, "relocation set")
        calls = []
        for off, (dest, resolved, part) in EDGES[addr].items():
            kind, add, symbol = edges[off]
            expected = 2 if resolved in ("fn", "data") else 4 if resolved is None else 9
            require(kind == expected and part in symbol and code[off:off+4] == bytes(4)
                    and add == (12 if addr == POINT and off == 284 else -4),
                    f"source {addr:#x}+{off} {symbol}")
            ld = destination(linked, va, off)
            if resolved == "data":
                data_check(target, dest, dest, addr)
                data_check(linked, ld, dest, va)
            elif resolved == "memcpy":
                for img, slot in [(target, dest), (linked, ld)]:
                    require(import_name(img, slot) == "memcpy", "copy import")
            elif part == "_Unwind_Resume":
                for img, stub in [(target, dest), (linked, ld)]:
                    require(import_name(img, relative(img, stub, b"\xff\x25"), True) == part, "unwind import")
            else:
                if isinstance(resolved, int):
                    require(target.relative()[dest] == resolved, "GOT")
                    ld = linked.relative()[ld]
                require(symbol.removeprefix(".text.") in names[ld], f"linked symbol {symbol} at {ld:#x}")
                if addr in (POINT, FORMAT):
                    chosen[dest] = ld
            calls.append(dict(offset=off, destination=hex(dest), resolved=resolved, symbol=symbol))
        comparison = compare_body(addr, raw, code, masks)
        for i in range(len(raw)):
            changed = bytearray(raw)
            changed[i] ^= 1
            try:
                compare_body(addr, changed, code, masks)
            except ValueError:
                continue
            raise ValueError(f"mutation accepted at {addr+i:#x}")
        rows.append(dict(start=addr, end=end, role=role, symbol=name, source_offset=len(bodies),
                         source_body_sha256=sha(code), target_body_sha256=sha(raw), target_hex=raw.hex(),
                         bindings=calls, relocations=masks, comparison=comparison))
        bodies.extend(code)
    gaps = []
    for addr in [0x2b3ddb0, 0x2e4b3d0, JOIN]:
        va = chosen[addr]
        name, = names[va]
        size = live[name][va]
        require(linked.exact_fde(va) == (va, va+size), "helper extent")
        code = at(linked, va, size)
        raw = at(target, addr, target.exact_fde(addr)[1]-addr)
        gaps.append(dict(start=addr, symbol=name, linked_hex=code.hex(), target_hex=raw.hex()))
    data_check(linked, destination(linked, chosen[JOIN], 49), 0x4304a5, chosen[JOIN])
    return rows, gaps, bodies.hex()+"\n"

# The range guard and join failure sit in a larger caller. Bind the actual
# instructions in that FDE, separately from the independently matched bodies.
CALLS = {
    0x2a0c08e: POINT, 0x2a0c151: DPOINT, 0x2a0c2b4: DPOINT,
    0x2a0afd5: 0x2b3daa0, 0x2a0affa: 0x2e4a980, 0x2a0b07b: JOIN,
    0x2a0b0df: DRANGE, 0x2a0b120: 0x230e6e0, 0x2a0b24d: DREADER,
    0x2a0b29d: IRANGE, 0x2a0b2c2: DRANGE, 0x2a0b2ef: 0x230e6e0,
    0x29b08b7: FORMAT, 0x29b0950: 0x29e25b0, 0x2b2c078: 0x2698f40,
}
DATA = {
    0x2a0aed3: 0x6445158, 0x2a0aeeb: 0x449dde, 0x2a0afc9: 0x6443d58,
    0x2a0b197: 0x6444f08, 0x2a0b1b1: 0x6445168, 0x2a0b1e4: 0x6443d70,
    0x2b2c061: 0x644ab80, 0x29b08ad: 0x4304a5,
}


# Observe the count/overflow, suspension, and error-dispatch branches in
# the original callers even in write mode. These checks do not qualify them.
GUARDS = {
    0x2a0ad1c: "4889e84c29f00f93c14883f8ff400f95c64020ce4080fe010f858a000000",
    0x2a0ad3f: "48ffc0488983e0000000",
    0x2a0adc4: "41b709e97b030000",
    0x2a0b004: "4883fd02751b41c60603488b442410c60003488b442408c60029b003",
    0x2a0b05b: "83fd01752d488dbb98000000",
    0x2a0b0b4: "41bd020000004531ff4989d4",
    0x2a0b0e4: "4584ff4889ef74114c3bb3e0000000751641b7284c89f0eb4a4889f84c89e741b7274d89eceb3c",
    0x2a0b12a: "41b709",
    0x2b2c07d: "4c8bb424900000004983fe02751548c744240800000000",
    0x2a0c02f: "0fb6542460889424f00000000f284424500f118424e0000000",
    0x2a0ad05: "0fb68301010000884424500f1083f10000000f29442440",
}


def control_data():
    # Change the actual data reached by a masked displacement, one byte at
    # a time. Use a private image view so no ELF or shared state is changed.
    class View:
        def __init__(self, data, base):
            self.blob = data
            self.base = base

        def offset(self, va):
            return va-self.base

    count = 0
    for address in [*TABLES, *STRINGS]:
        if address in TABLES:
            size = 4*len(TABLES[address])
        else:
            size = len(STRINGS[address])
        root = DISPLAY if address == 0x47b390 else POINT
        for i in range(size):
            original = at(target, address, size)
            damaged = bytearray(original)
            damaged[i] ^= 1
            view = View(bytes(damaged), address)
            try:
                data_check(view, address, address, root)
            except ValueError:
                count += 1
                continue
            raise ValueError(f"missed changed data at {address+i:#x}")
    return count


def static():
    for site, raw in GUARDS.items():
        require(at(target, site, len(raw)//2).hex() == raw, f"guard {site:#x}")
    for site, address in CALLS.items():
        require(relative(target, site, b"\xe8") == address, f"call {site:#x}")
    for site, address in DATA.items():
        require(at(target, site, 2) == b"\x48\x8d" and destination(target, site, 3) == address,
                f"data {site:#x}")
        data_check(target, address, address, 0)
    require(destination(target, 0x29b0890, 3) == 0x24a7c50 and
            destination(target, 0x29b08a1, 3) == 0x64e1880 and
            target.relative()[0x64e1880] == 0x5ce1860, "join arguments")
    scopes = []
    for va in (0x2a0bf50, 0x2a0acc0, 0x2b2be60, 0x2b3daa0, 0x2e4a980):
        _, end = target.exact_fde(va)
        raw = at(target, va, end-va)
        scopes.append(dict(start=va, end=end, sha256=sha(raw), target_hex=raw.hex()))
    return scopes


if __name__ == "__main__":
    from replay import verify_export
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = load_image()
    scope = static()
    print("PASS", len(GUARDS), "caller guards and", control_data(), "changed table/string bytes rejected")
    rows, gaps, raw = collect(args.binary)
    windows = [dict(start=r["start"], end=r["end"]) for r in rows if r["start"] != DISPLAY]
    report = dict(target_sha256=SHA256, records=rows, windows=windows, unmatched=gaps,
                  callers=scope, calls={hex(k): hex(v) for k, v in CALLS.items()})
    for name, contents in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", raw)]:
        path = HERE / name
        if args.write:
            path.write_text(contents)
        verify_export(path, contents)
    for row in rows:
        print(hex(row["start"]), row["role"], row["end"]-row["start"],
              len(row["bindings"]), "relocations, all positions challenged")
    for row in gaps:
        print(hex(row["start"]), "unmatched", len(row["linked_hex"])//2, "vs", len(row["target_hex"])//2)
    print("PASS", len(CALLS), "caller edges,", len(windows), "new windows,",
          sum(w["end"]-w["start"] for w in windows), "bytes")
