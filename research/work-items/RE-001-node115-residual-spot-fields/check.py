"""RE-001 #3929. Borrowed MessagePack map fields on the SpotMeta ta2 path."""
import csv
import json
from pathlib import Path
import runpy
import sys

import capstone

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
prior = runpy.run_path(str(ITEMS/"RE-001-node115-fee-volume-writers/census.py"))
from byte_progress import compare
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

sha, reader = prior["sha"], prior["reader"]
ROWS = {0x293e980: ("wo", 0x5feb8a, 0x2205cc0, 16),
        0x293fcb0: ("h", 0x5fe990, 0x2249950, 40)}
WRITE = 0x25e8750
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def body(t, a):
    return t.read(a, t.fde[a]-a)


def decode(t, a):
    raw = body(t, a)
    ins = {i.address: i for i in MD.disasm(raw, a)}
    if not (sum(i.size for i in ins.values()) == len(raw)):
        raise AssertionError()
    return ins


def routes(t):
    calls = {0x2926290: {0x292667f: 0x2940cc0},
             0x2940cc0: {0x2940dd6: 0x2234950},
             0x2234950: {0x2234cd2: 0x2928d10},
             0x2928d10: {0x2928f1a: 0x293e980, 0x2928f57: 0x293fcb0}}
    result = []
    for start, sites in calls.items():
        ops = decode(t, start)
        for pc, dest in sites.items():
            if not (ops[pc].mnemonic == "call" and ops[pc].op_str == hex(dest) and dest in t.fde):
                raise AssertionError()
            result.append(dict(parent=start, end=t.fde[start], site=pc, dest=dest,
                               call=ops[pc].bytes.hex()))
    keys = b"testrsteaerciewots"
    if not (t.read(0x5feb7c, len(keys)) == keys):
        raise AssertionError()
    result.append(dict(start=0x5feb7c, literals=keys.decode()))
    return result


def functions(root):
    for path in sorted((root/"target/release/deps").glob("aq_field-*.aq_field.*.rcgu.o")):
        obj = path.read_bytes()
        for sym, code, ops in reader.Object(obj).functions():
            yield sym, code, ops, obj


def inspect(t, root):
    funcs = list(functions(root))
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    ledger = ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv"
    with ledger.open() as f:
        scope = {r[0]: r for r in csv.reader(f, delimiter="\t") if not r[-1]}
    blob, records, helpers = b"", [], {}
    for a, (key, literal, collect, stride) in ROWS.items():
        raw = body(t, a)
        if not (scope[hex(a)][1:4] == [hex(t.fde[a]), str(len(raw)), ""]):
            raise AssertionError()
        (sym, code, ops, obj), = [f for f in funcs if "15serialize_field" in f[0]
                                  and len(f[1]) == len(raw)]
        if not ("SerializeStruct" in sym and "rmp_serde" in sym):
            raise AssertionError()
        mask = prior["fields"](ops)
        stats = compare(code, raw, mask)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        ins = decode(t, a)
        placed = bytearray(code)
        masked, bindings = set(), []
        for (q, kind, add, callee), dest in zip(ops, [literal, WRITE, collect], strict=True):
            if not (add == -4 and code[q:q+4] == bytes(4)):
                raise AssertionError()
            if dest == literal:
                ob = reader.Object(obj)
                (sec,) = [section for section, name in zip(ob.sh, ob.names) if name == callee]
                if not (obj[sec[4]:sec[4]+sec[5]] == key.encode() == t.read(dest, len(key))):
                    raise AssertionError()
                if not (kind == 2 and q == 33 and ins[a+q-3].mnemonic == "lea"):
                    raise AssertionError()
                if not (ins[a+q+4].op_str == "edx, " + str(len(key))):
                    raise AssertionError()
            else:
                if not (kind == 4 and ("write_str" if dest == WRITE else "collect_seq") in callee):
                    raise AssertionError()
                if not (ins[a+q-1].mnemonic == "call" and ins[a+q-1].op_str == hex(dest)):
                    raise AssertionError()
            if not (t.dest(a, {"offset": q, "addend": add}) == dest):
                raise AssertionError()
            placed[q:q+4] = (dest-a-q+add).to_bytes(4, "little", signed=True)
            masked.update(range(q, q+4))
            bad = bytearray(raw)
            bad[q] ^= 1
            if not (compare(code, bad, mask)["relocation_qualified"]):
                raise AssertionError()
            if not (a+q+4+int.from_bytes(bad[q:q+4], "little", signed=True) != dest):
                raise AssertionError()
            bindings.append(dict(offset=q, symbol=callee, target=dest))
            if dest == literal:
                continue
            if dest not in helpers:
                (_, child, child_ops, _), = [f for f in funcs if f[0] == callee]
                other = body(t, dest)
                helpers[dest] = dict(symbol=callee, source_length=len(child), target_length=len(other),
                                     source_sha256=sha(child), target_sha256=sha(other))
                if len(child) == len(other):
                    hmask = prior["fields"](child_ops)
                    helpers[dest].update(relocations=hmask, comparison=compare(child, other, hmask))
            if not (helpers[dest]["symbol"] == callee):
                raise AssertionError()
        if not (placed == raw and t.b.count(raw) == 1):
            raise AssertionError()
        for q in set(range(len(raw)))-masked:
            bad = bytearray(raw)
            bad[q] ^= 1
            if not (not compare(code, bad, mask)["relocation_qualified"]):
                raise AssertionError()
        records.append(dict(key=key, stride=stride, start=a, end=t.fde[a], symbol=sym, source_offset=len(blob),
                            source_body_sha256=sha(code), target_body_sha256=sha(raw),
                            target_hex=raw.hex(), relocations=mask, bindings=bindings, comparison=stats,
                            frame=prior["frame"](obj, sym, image.frame(a))))
        blob += code
    return blob, dict(target_sha256=reader.SHA, records=records, helpers=helpers,
                      callers=routes(t))
def register(doc, files):
    if not (HERE.parent == ITEMS):
        raise AssertionError()
    source, ev = map(str, files)
    pins = {str(p): sha(b) for p, b in files.items()}
    existing = load()["windows"]
    windows = []
    for i, r in enumerate(doc["records"]):
        a, end = r["start"], r["end"]
        label, _, _, _ = ROWS[a]
        key = f"node115-residual-spot-fields-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < end and w["end"] > a:
                if not (w["id"] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component="foundation", dependency="vendored-crates", target="node115", start=a, end=end, evidence=ev,
            label=f"rmp-serde 1.3.0 SpotMeta ta2 {label} map field ({a:#x})",
            boundary_basis="Complete FDE, decoded callers, STT_FUNC and matching unwind",
            source_kind="Rust 1.95.0 ThinLTO rmp-serde SerializeStruct, three probe units",
            source=dict(path=source, offset=r["source_offset"], length=end-a,
                        encoding="binary", body_sha256=r["source_body_sha256"]),
            target_body_sha256=r["target_body_sha256"],
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)


if __name__ == "__main__":
    if not (__debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    t = reader.Target()
    left, right = map(Path, sys.argv[1:3])
    if not (left.resolve() != right.resolve()):
        raise AssertionError()
    blob, doc = inspect(t, left)
    if not ((blob, doc) == inspect(t, right)):
        raise AssertionError()
    files = {HERE/"bodies.bin": blob, HERE/"comparison.json": (json.dumps(doc, indent=2)+"\n").encode()}
    for path, data in files.items():
        if sys.argv[3:]:
            path.write_bytes(data)
        if not (path.read_bytes() == data):
            raise AssertionError()
        print(sha(data), path.name)
    print("Linux x86-64 #115", reader.SHA)
    for r in doc["records"]:
        s = r["comparison"]
        print(hex(r["start"]), hex(r["end"]), s["raw_equal_bytes"], "raw,",
              s["equal_non_relocation_bytes"], "outside", len(r["bindings"]), "operands")
    for a, h in doc["helpers"].items():
        print(hex(a), h["source_length"], h["target_length"], h.get("comparison", {}).get("relocation_qualified"))
    print("Both builds agree. Stable mutations, call redirects, shorter frames rejected.")
    if sys.argv[3:] == ["--register"]:
        register(doc, files)
