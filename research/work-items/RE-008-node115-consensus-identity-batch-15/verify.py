"""RE-008 #3926. Rebuild the counted channel ends and their shared channels, and compare whole #115 FDEs."""
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-node115-consensus-signing-bindings"))
from verify import Object, Target, SHA, ROOT, compare, check, sha

VENDOR = "src/net-utils/vendor"
MANIFEST = """[workspace]
[package]
name = "tk"
version = "0.1.0"
edition = "2021"
[dependencies]
tokio = { version = "=1.53.1", features = ["sync", "rt", "parking_lot"] }
[profile.release]
overflow-checks = true
lto = "thin"
[patch.crates-io]
"""
FLAGS = ["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "--edition=2021", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Clto=thin", "-Ldependency=DEPS", "--extern=tokio=TOKIO"]
# The message crate has three units. The receivers come from two downstream units, the senders from one.
MESSAGES = FLAGS+["-Ccodegen-units=3", "--crate-type=rlib", "--crate-name=messages", "messages.rs"]
CHANNELS = {name: FLAGS+[f"-Ccodegen-units={units}", "--crate-type=cdylib", "--crate-name=channels",
                         "-Csave-temps", "--extern=messages=libmessages.rlib",
                         "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", f"--out-dir={name}", "channels.rs"]
            for name, units in (("senders", 1), ("receivers", 2))}

PLT32, GOTPCREL = 4, 9
SDALLOCX, CLEANUP_PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
SLOTS = {SDALLOCX: 0x635de30, CLEANUP_PANIC: 0x1680cab}
# GOT slot of each Arc::drop_slow and the function its relative relocation names.
COUNTER, ROWS, BODY, BUFFER = 0x64e4ca8, 0x64e4fa0, 0x64e4f98, 0x64e4cb8
ARCS = {COUNTER: 0x5a8c0f0, ROWS: 0x5a8b3e0, BODY: 0x5a8d7c0, BUFFER: 0x5a8e7c0}
# Payload: Arc<Chan>::drop_slow slot and body, Rx::drop, Tx::find_block.
CHANNEL = {
    "messages..Frame": (0x64e71d8, 0x5a8ddf0, 0x2cd9a10, None),
    "messages..PeerView": (0x64e71e8, 0x5a8bdb0, 0x2cd9850, 0x2cd0390),
    "alloc..string..String": (0x64e6ef8, 0x5a8d2f0, 0x2cd9ec0, 0x2cd01d0),
    "messages..Task": (0x64e6f00, 0x5a8d900, 0x2cda410, 0x2cd0010),
    "messages..Message": (0x64e72e0, 0x5a8cf40, 0x2cd9d00, 0x2ccf750),
    "messages..Stored": (0x64e72e8, 0x5a8d490, None, 0x2ccfc90),
    "u64": (0x64e72d0, 0x5a8d6d0, 0x2cda700, None),
    "messages..Words": (0x64e7230, 0x5a8b510, 0x2cda0b0, None),
    "messages..Words/2": (0x64e72f8, 0x5a8d5b0, 0x2cda0b0, None),
}
# Payload bytes. A tokio block holds 32 values and 32 bytes of links.
PAYLOAD = {"messages..Frame": 16, "messages..PeerView": 176, "alloc..string..String": 24, "messages..Task": 64,
           "messages..Message": 376, "messages..Stored": 48, "u64": 8, "messages..Words": 40, "messages..Words/2": 40}
RECEIVERS = {
    "messages..Frame": [0x2a93270, 0x2c821c0], "messages..PeerView": [0x2a93d90, 0x2c82910],
    "alloc..string..String": [0x2ac0360, 0x2ca3ef0], "messages..Task": [0x2ac1e10, 0x2ca5680],
    "messages..Message": [0x2ac2350, 0x2ca5ef0], "u64": [0x2ab9630],
    "messages..Words": [0x2a96b10, 0x2c84ac0], "messages..Words/2": [0x2ac6260, 0x2ca8ca0],
}
SENDERS = {
    "messages..PeerView": [0x2a93e20, 0x2c829a0], "alloc..string..String": [0x29f2580, 0x2ac03f0, 0x2ca3f80],
    "messages..Task": [0x29f2a90, 0x2ac1ea0, 0x2ca5710], "messages..Message": [0x2ac23e0, 0x2ca5f80],
    "messages..Stored": [0x2ac3360, 0x2ca6ba0, 0x2e02be0],
}
# Functions of the consensus closure packet (server.rs, state.rs, rpc.rs) that use the rebuilt ones.
CALLERS = [0x29f7280, 0x29f7780, 0x2af0660, 0x2af77f0, 0x2cbbbe0, 0x2e1b6b0, 0x4faf9c0, 0x5a7b2c0, 0x5a7dce0]
FREE = ("_rjem_sdallocx", GOTPCREL, SDALLOCX)
UNWIND = ("_Unwind_Resume", PLT32, RESUME)
PANIC = ("panic_in_cleanup", GOTPCREL, CLEANUP_PANIC)


def arc(slot):
    return "Arc$LT$T$C$A$GT$9drop_slow", GOTPCREL, slot


def pop(dest):
    return "list11Rx$LT$T$GT$3pop", PLT32, dest


def units():
    """(build, role, symbol pattern, #115 address, size, one edge per relocation in offset order)."""
    slow = r"Arc\$LT\$T\$C\$A\$GT\$9drop_slow"
    words = [pop(0x5819770), FREE, FREE, FREE, UNWIND, PANIC]
    yield "senders", "Arc<AtomicU64>::drop_slow", slow, 0x5a8c0f0, 30, [FREE]
    yield "senders", "Arc<Vec<Row>>::drop_slow", slow, 0x5a8b3e0, 155, [arc(BUFFER), FREE, FREE]
    yield "senders", "Arc<Chan<Words>>::drop_slow", slow, 0x5a8b510, 274, words
    yield "senders", "Arc<Chan<Words>>::drop_slow, second copy", slow, 0x5a8d5b0, 274, words
    yield "senders", "Arc<Chan<String>>::drop_slow", slow, 0x5a8d2f0, 296, [
        FREE, pop(0x5819f10), FREE, FREE, UNWIND, PANIC]
    yield "senders", "Arc<Chan<Frame>>::drop_slow", slow, 0x5a8ddf0, 403, [
        arc(BODY), arc(ROWS), pop(0x581a100), arc(BUFFER), FREE, FREE, arc(ROWS), FREE, UNWIND, PANIC]
    yield "senders", "drop Stored", r"drop_in_place\$LT\$messages\.\.Stored\$GT\$", 0x4f33da0, 132, [
        arc(BUFFER), FREE, ("drop_in_place$LT$messages..Parent$GT$", PLT32, 0x4f34080), FREE, FREE, UNWIND]
    for build, end, size, table in (("receivers", "Receiver", 137, RECEIVERS), ("senders", "Sender", 270, SENDERS)):
        for payload, starts in table.items():
            slot, _, release, block = CHANNEL[payload]
            name = payload.split("/")[0]
            first = (("chan..Rx$LT$T$C$S$GT$$u20$as$u20$core..ops..drop..Drop", PLT32, release)
                     if end == "Receiver" else ("list11Tx$LT$T$GT$10find_block", PLT32, block))
            pattern = rf"Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.Unbounded{end}\$LT\${re.escape(name)}\$GT\$"
            for start in starts:
                yield (build, f"drop Counted<Unbounded{end}<{payload}>>", pattern, start, size,
                       [first, arc(slot), arc(COUNTER), arc(slot), arc(COUNTER), UNWIND, PANIC, PANIC])


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        shutil.copytree(ROOT / VENDOR, tmp / "vendor")
        crates = sorted(d.name for d in (tmp / "vendor").iterdir())
        patches = "".join(f'{name.rsplit("-", 1)[0]} = {{ path = "vendor/{name}" }}\n' for name in crates)
        (tmp / "src").mkdir()
        (tmp / "src/lib.rs").write_text("", encoding="utf-8")
        (tmp / "Cargo.toml").write_text(MANIFEST+patches, encoding="utf-8")
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--offline", "--target-dir=target"],
                       check=True, cwd=tmp, stderr=subprocess.DEVNULL)
        deps = "target/release/deps"
        tokio, = (tmp / deps).glob("libtokio-*.rlib")
        for name in ("messages.rs", "channels.rs"):
            (tmp / name).write_bytes((HERE / "source" / name).read_bytes())
        for args in (MESSAGES, *CHANNELS.values()):
            args = [a.replace("DEPS", deps).replace("TOKIO", f"{deps}/{tokio.name}") for a in args]
            subprocess.run(args, check=True, cwd=tmp)
        return {name: [f.read_bytes() for f in sorted((tmp / name).glob("channels.*.rcgu.o"))
                       if re.match(r"channels\.(channels|messages)\.", f.name)] for name in CHANNELS}


def pick(objects, pattern, actual, edges):
    """The one function of this name whose bytes match outside its own relocation fields."""
    found = []
    for obj in objects:
        for name, kind, index, value, size in obj.syms:
            if kind != 2 or not index or value or size != len(actual) or not re.search(pattern, name):
                continue
            rows, body = list(obj.relocs(index)), obj.body(index)
            masked = {i for off, *_ in rows for i in range(off, off+4)}
            roles = len(rows) == len(edges) and all(want in row[3] for (want, *_), row in zip(edges, rows))
            if roles and all(i in masked or body[i] == actual[i] for i in range(size)):
                found.append((name, body, rows))
    check(found and len({(b, tuple(r[:3] for r in rows)) for _, b, rows in found}) == 1,
          (pattern, len(actual), len(found)))
    return found[0]


def block_sizes(target):
    """Each channel's drop_slow must free blocks of the size its payload implies."""
    for payload, (_, start, _, _) in CHANNEL.items():
        move = b"\xbe"+struct.pack("<I", 32*PAYLOAD[payload]+32)
        check(move in target.body(start), ("block size", payload))
    return {payload: 32*size+32 for payload, size in PAYLOAD.items()}


def slots(target):
    wanted = SLOTS | ARCS | {slot: body for slot, body, *_ in CHANNEL.values()}
    for slot, dest in wanted.items():
        check(target.relative[slot] == dest and dest in target.ends, f"slot {slot:#x}")
    return {hex(slot): hex(dest) for slot, dest in sorted(wanted.items())}


def callers(target, records):
    """Every function is called from the closure packet or from another function here."""
    packet = json.loads((HERE.parent / "RE-008-node115-consensus-closure/records.json").read_text(encoding="utf-8"))
    closure = {int(f["start_va"], 16) for row in packet["files"] for f in row["fdes"]}
    check(closure.issuperset(CALLERS), "closure packet")
    starts = {r["start"] for r in records}
    calls = {start: [] for start in starts}
    for user in [*CALLERS, *sorted(starts)]:
        body = target.body(user)
        for opcode in (b"\xe8", b"\xe9", b"\xff\x15", b"\xff\x25"):
            for m in re.finditer(re.escape(opcode), body[:-4]):
                at = m.end()
                if at+4 > len(body):
                    continue
                dest = user+at+4+struct.unpack_from("<i", body, at)[0]
                dest = target.relative.get(dest) if len(opcode) == 2 else dest
                if dest in starts and dest != user:
                    calls[dest].append(user+m.start())
    check(all(calls.values()), "caller")
    return {hex(start): [hex(a) for a in sorted(sites)[:4]] for start, sites in sorted(calls.items())}


def analyze(target, objects, role, pattern, start, size, edges):
    actual = target.body(start)
    check(len(actual) == size, "whole FDE")
    symbol, body, rows = pick(objects, pattern, actual, edges)
    linked, fields, sites = bytearray(body), [], []
    for (want, kind, dest), (off, typ, add, sym, *_) in zip(edges, rows, strict=True):
        check(typ == kind and add == -4 and body[off:off+4] == bytes(4) and want in sym, ("RELA field", want, sym))
        struct.pack_into("<i", linked, off, dest+add-start-off)
        fields.append(dict(offset=off, type=typ, addend=add, width=4))
        sites.append(dict(role=want, destination=dest))
    result = compare(body, actual, fields)
    check(result["relocation_qualified"] and linked == actual, (hex(start), "S+A-P prediction"))
    masked = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
    for pos in range(size):
        changed = bytearray(actual)
        changed[pos] ^= 1
        check(compare(body, changed, fields)["relocation_qualified"] == (pos in masked)
              and changed != linked, "corruption control")
    return dict(start=start, end=start+size, role=role, symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol),
                source_body_sha256=sha(body), target_body_sha256=sha(actual), prediction_sha256=sha(linked),
                comparison=result, relocations=fields, sites=sites), body


def rebuild(target):
    objects = {name: [Object(data) for data in files] for name, files in build().items()}
    records, code, seen = [], b"", {}
    for name, *unit in units():
        record, body = analyze(target, objects[name], *unit)
        # Functions with the same body share one excerpt.
        record["source_offset"] = seen.setdefault(body, len(code))
        if record["source_offset"] == len(code):
            code += body
        records.append(record | {"build": name})
    return records, code


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    got, blocks = slots(target), block_sizes(target)
    records, code = rebuild(target)
    check((records, code) == rebuild(target), "two fresh builds")
    result = dict(target_sha256=SHA, vendor=VENDOR, manifest=MANIFEST, builds=dict(messages=MESSAGES, **CHANNELS),
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  got=got, block_bytes=blocks, call_sites=callers(target, records), records=records)
    for name, text in (("records.json", json.dumps(result, indent=1)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n", encoding="utf-8")
        check((HERE / name).read_text(encoding="utf-8") == text+"\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], r["end"]-r["start"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 counted channel ends, {len(records)} FDEs, {total} bytes, {total} corruption controls, two builds")


if __name__ == "__main__":
    main()
