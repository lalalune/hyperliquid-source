"""Static node #115 L1Map::remove with 32-byte keys and shared byte buffers."""
import json
from pathlib import Path
import runpy
import sys
import struct

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
vector = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-vector-insert/check.py"))
# The two existing extractors import unrelated modules under this name.
sys.modules.pop("census")
scalar = runpy.run_path(str(HERE.parent / "RE-001-node115-l1map-scalar-removal/verify.py"))
c, lock = vector["c"], vector["lock"]
from vaults_registry_i3925 import load, upsert_windows

START = 0x4ddd570
END = 0x4ddd743
SLOW = 0x5a8e7c0
DEST = [0x51d94e0, 0x57f5ee0, 0x5b88e00, 0x524e8d0, 0x5818130, 0x64e4cb8,
        0x63f0a50, 0x64df4c0]
ROLES = ["8BTreeMap", "16binary_search_by", "9from_iter", "4Drop4drop",
         "9wrap_copy", "9drop_slow", "_Unwind_Resume", "16panic_in_cleanup"]


TREE = 0x51d94e0
TD = [0x64dfb50, 0x4d33260, 0x64df4a0, 0x64a36d0, 0x64df830, 0x913418, 0x649a528,
      0x64df730, 0x64e4cb8, 0x63f0a50, 0x64df4c0]


def extract(directory, control=False, tree=False):
    objects = {}
    units = []
    for pattern in ("probe.probe*.rcgu.o", "probe.bridge*.rcgu.o"):
        for path in sorted(directory.glob(pattern)):
            obj = scalar["B"](path.read_bytes())
            units.append(obj)
            for name in obj.functions:
                objects.setdefault(name, []).append(obj)

    def function(name):
        obj, = objects[name]
        code, fields = obj.functions[name]
        sec, = [s for n, s, off in obj.symbols if n == name and not off and s.startswith(".text.")]
        if not (code == obj.data[sec]):
            raise AssertionError()
        names = []
        for field, (off, kind, add, (sym, _, value)) in zip(fields, obj.operands(sec), strict=True):
            if not ((off, kind, add) == (field["offset"], field["kind"], -4)):
                raise AssertionError()
            if not (field["addend"] == -4 and not value):
                raise AssertionError()
            names.append(sym.removeprefix(".text."))
        return code, fields, names

    name, = [s for s in objects if s.startswith("_RNvMs_") and "5L1Map" in s and "6remove" in s]
    code, fields, names = function(name)
    if not (all(role in sym for role, sym in zip(ROLES, names, strict=True))):
        raise AssertionError()
    if not ("6remove" in names[0]):
        raise AssertionError()
    if control:
        if not (len(code) == 466 and fields[5]["kind"] == 4):
            raise AssertionError()
        inner, _, _ = function(names[0])
        if not (len(inner) == 437):
            raise AssertionError()
        return code, inner
    if tree:
        name = names[0]
        code, fields, names = function(name)
        if not ([names[i] for i in [0, 2, 9]] == ["memcmp", "_rjem_sdallocx", "_Unwind_Resume"]):
            raise AssertionError()
        for i, role in [(1, "remove_kv_tracking"), (4, "unwrap_failed"), (7, "5panic"),
                        (8, "9drop_slow"), (10, "panic_in_cleanup")]:
            if not (role in names[i]):
                raise AssertionError()
    obj, = objects[name]
    cleanup = ".gcc_except_table." + name
    if not (not list(obj.operands(cleanup))):
        raise AssertionError()
    frame = scalar["U"]["compiler_frame"](obj, ".text." + name, cleanup, len(code))
    if tree:
        def data(index):
            sym = names[index]
            if sym in obj.data and obj.data[sym]:
                return obj, sym
            result, = [(u, sec) for u in units for n, sec, off in u.symbols
                       if n == sym and sec and not off]
            return result

        def location(index):
            unit, sec = data(index)
            loc = unit.data[sec]
            if not (len(loc) == 24 and loc[:8] == bytes(8)):
                raise AssertionError()
            (off, kind, add, (_, path, base)), = unit.operands(sec)
            if not ((off, kind) == (0, 1)):
                raise AssertionError()
            size, = struct.unpack_from("<Q", loc, 8)
            return loc, unit.data[path][base+add:base+add+size]

        unit, sec = data(5)
        helpers = [function(names[1]), location(3), unit.data[sec], location(6)]
    else:
        helpers = [function(s) for s in names[:6]]
    return name, code, fields, names, frame, obj.data[cleanup], helpers


def checked(start, target, code, fields, destinations):
    if not (c.operands(target) == c.operands(code) == {f["offset"]: f["kind"] for f in fields}):
        raise AssertionError()
    if not (c.compare(start, target, code, fields, destinations)):
        raise AssertionError()
    for bad in (target[:-1], target+b"\0"):
        if not (not c.compare(start, bad, code, fields, destinations)):
            raise AssertionError()
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        if not (not c.compare(start, bad, code, fields, destinations)):
            raise AssertionError()
    raw = sum(x == y for x, y in zip(code, target, strict=True))
    print(hex(start), len(code), "raw", raw, "outside", len(code)-4*len(fields),
          "rejected short, extended and all byte mutations", c.sha(code), c.sha(target))
    return raw


def main():
    if not __debug__ or sys.argv[2:] not in ([], ["--register"]):
        raise SystemExit("check.py BUILD_ROOT [--register] requires assertions")
    root = Path(sys.argv[1])
    t = lock.Target()
    if not (c.SHA == lock.SHA):
        raise AssertionError()
    print("node115", c.SHA, "capstone", c.capstone.__version__, "pyelftools", c.elftools.__version__)
    for tree in (False, True):
        check(t, root, tree)


def check(t, root, tree):
    if tree:
        start, end, dests, sites = TREE, TREE+444, TD, [0x4ddd5a1]
        prefix = "tree-"
        result = extract(root/"first", tree=True)
        if not (result == extract(root/"second", tree=True)):
            raise AssertionError()
    else:
        start, end, dests, sites = START, END, DEST, [0x57e6b5f, 0x57e6c9b]
        prefix = ""
        result = extract(root/"first")
        if not (result == extract(root/"second")):
            raise AssertionError()
    calls = vector["sites"](t, start, sites)
    symbol, code, fields, names, cf, lsda, helpers = result
    target = t.body(start)
    local = extract(root/"local", True)[int(tree)]
    if not (not c.compare(start, target, local, fields, dests)):
        raise AssertionError()
    print("local cleanup control", len(local), c.sha(local), "rejected")
    frame = t.fdes[start]
    if not (frame["end"] == end and frame["section"] == ".text"):
        raise AssertionError()
    raw = checked(start, target, code, fields, dests)
    cie, fde = (bytes.fromhex(cf[k]) for k in ["cie", "fde"])
    tc, tf = (c.record(t.data, t.offset(frame[k])) for k in ["cie", "fde"])
    if not (tc[:19]+tc[23:] == cie[:19]+cie[23:]):
        raise AssertionError()
    if not (tf[12:17] == fde[12:17] and tf[21:].rstrip(b"\0") == fde[21:].rstrip(b"\0")):
        raise AssertionError()
    if not (t.read(frame["lsda"], len(lsda)) == lsda):
        raise AssertionError()
    print("CIE", cie.hex(), tc.hex(), "FDE", fde.hex(), tf.hex(), "LSDA", lsda.hex())
    for f, dest, name in zip(fields, dests, names, strict=True):
        print("operand", f["offset"], f["kind"], hex(dest), name)
    if tree:
        tracking, first, msg, second = helpers
        if not (t.imports[TD[0]] == "memcmp"):
            raise AssertionError()
        if not (t.relative[TD[4]] == 0x1680c10 and t.relative[TD[7]] == 0x1680e60):
            raise AssertionError()
        if not (msg == t.read(TD[5], len(msg)) == b"assertion failed: self.height > 0"):
            raise AssertionError()
        for slot, (loc, path) in [(TD[3], first), (TD[6], second)]:
            if not (loc == t.read(slot, 24)):
                raise AssertionError()
            if not (path == t.read(t.relative[slot], len(path))):
                raise AssertionError()
            print("location", hex(slot), loc.hex(), path)
        print("literal", hex(TD[5]), msg)
        helper_pairs = [(TD[1], tracking)]
    else:
        helper_pairs = list(zip(DEST[:5], helpers[:5], strict=True))
        slow, sl_fields, sl_names = helpers[-1]
        if not (sl_names == ["_rjem_sdallocx"] * 2):
            raise AssertionError()
        checked(SLOW, t.body(SLOW), slow, sl_fields, [0x64df4a0]*2)
    if not (t.relative[dests[-3]] == SLOW and t.relative[dests[-1]] == 0x1680cab):
        raise AssertionError()
    if not (t.plt_import(dests[-2]).split("@")[0] == "_Unwind_Resume"):
        raise AssertionError()
    if not (t.relative[0x64df4a0] == 0x635de30):
        raise AssertionError()
    expected = {
        0x57f5ee0: [0x64dfb50]*5,
        0x5b88e00: [0x64df498, 0x64df480, 0x51e06d0, 0x51e06d0, 0x64e4cb8,
                    0x51e06d0, 0x5963a10, 0x5252ac0, 0x64df4c0, 0x51bd0e0,
                    0x64df4c0, 0x5252ac0, 0x5b0dd90, 0x64df4c0, 0x5252ac0,
                    0x63f0a50, 0x64df4c0],
        0x524e8d0: [0x51e06d0, 0x64e4cb8, 0x51e06d0, 0x51bd0e0, 0x63f0a50, 0x64df4c0],
        0x5818130: [0x64df568]*9,
        0x4d33260: [0x4d29260]*2,
    }
    if not (t.imports[0x64df568] == "memmove"):
        raise AssertionError()
    for addr, (src, rel, refs) in helper_pairs:
        dst = t.body(addr)
        print("helper", hex(addr), len(src), len(dst), c.sha(src), c.sha(dst))
        if addr == TREE:
            child, body, fields2, edges, *_ = extract(root/"first", tree=True)
            if not (child == names[0] and (src, rel, refs) == (body, fields2, edges)):
                raise AssertionError()
            if not (c.compare(addr, dst, src, rel, TD)):
                raise AssertionError()
            continue
        if not (c.compare(addr, dst, src, rel, expected[addr])):
            raise AssertionError()
        for f, ref in zip(rel, refs, strict=True):
            print(" ", f["offset"], hex(c.destination(dst, addr, f["offset"])), ref)
    record = dict(target_sha256=c.SHA, frame=frame, target_body_sha256=c.sha(target),
                  source_body_sha256=c.sha(code), symbol=symbol, relocations=fields,
                  destinations=dests, references=names, calls=calls, lsda=lsda.hex(),
                  raw_equal_bytes=raw, unmasked_equal_bytes=len(code)-4*len(fields))
    ev, binary = HERE/(prefix+"record.json"), HERE/(prefix+"body.bin")
    row = dict(id="node115-foundation-transaction-remove-4ddd570", component="foundation",
               label="L1Map remove, 32-byte key and Arc<Vec<u8>> layout",
               target="node115", start=start, end=end, target_body_sha256=c.sha(target),
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=c.sha(code)),
               source_kind="Rust 1.95.0 ThinLTO base map, shared tree removal and Arc cleanup",
               boundary_basis="Complete .text FDE, two RPC calls, CFI and LSDA",
               evidence=str(ev), relocations=dict(path=str(ev), pointer=["relocations"]))
    if tree:
        row.update(id="node115-foundation-transaction-remove-51d94e0", dependency="rust-alloc",
                   label="BTreeMap remove, 32-byte key and Arc<Vec<u8>> layout",
                   source_kind="Rust 1.95.0 ThinLTO sysroot BTreeMap removal with 32-byte keys",
                   boundary_basis="Complete .text FDE called by 0x4ddd570, CFI and LSDA")
    registry = load()
    files = {ev: (json.dumps(record, indent=2)+"\n").encode(), binary: code}
    pins = {str(k): c.sha(v) for k, v in files.items()}
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < end and w["end"] > start]
    if "--register" in sys.argv:
        if not (not overlaps or [w["id"] for w in overlaps] == [row["id"]]):
            raise AssertionError()
        for path, value in files.items():
            path.write_bytes(value)
        upsert_windows([row], shard="research/byte-windows/fp-foundation.json", evidence=pins)
    else:
        if not (overlaps == [row]):
            raise AssertionError()
        if not (all(path.read_bytes() == value for path, value in files.items())):
            raise AssertionError()
        if not (all(registry["evidence_sha256"][k] == v for k, v in pins.items())):
            raise AssertionError()


if __name__ == "__main__":
    main()
