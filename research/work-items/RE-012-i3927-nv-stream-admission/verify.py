"""RE-012 #3927, static comparison of the #115 NV stream admission path."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

ROOT = HERE.parents[2]
ITEMS = ROOT/"research/work-items"
POLL = ITEMS/"RE-012-i3927-node-runtime-dec24-wave41"
W = runpy.run_path(str(ITEMS/"RE-012-i3927-thread-closure-tables/witness.py"))
from unwind_compare_115 import Object, SHA256, load_target, require
import byte_progress as bp

START = 0x5A89540
SIZE = 660
TEXT = b"Too many unconfirmed blocks"
FLAGS = runpy.run_path(str(POLL/"verify.py"))["RUSTFLAGS"]
# Field offset, ELF relocation kind, symbol fragment, linked symbol address,
# and (for GOT references only) the expected target of the loader relocation.
EDGES = [
    (206, 9, "_rjem_malloc", 0x64DF480, 0x6355830),
    (222, 2, ".rodata.", 0x93BA20, None),
    (233, 2, ".rodata.", 0x93BA20, None),
    (297, 9, "drop_slow", 0x64E4F98, 0x5A8D7C0),
    (316, 9, "drop_slow", 0x64E4FA0, 0x5A8B3E0),
    (406, 9, "grow_one", 0x64E5020, 0x5962620),
    (486, 9, "grow_one", 0x64E5020, 0x5962620),
    (555, 9, "handle_error", 0x64DF498, 0x141E264),
    (570, 4, "base..Signed", 0x5A3CFC0, None),
    (578, 9, "panic_in_cleanup", 0x64DF4C0, 0x1680CAB),
    (591, 4, "base..Signed", 0x5A3CFC0, None),
    (606, 4, "base..Signed", 0x5A3CFC0, None),
    (616, 4, "vec..Vec", 0x5A41650, None),
    (624, 9, "panic_in_cleanup", 0x64DF4C0, 0x1680CAB),
    (630, 9, "panic_in_cleanup", 0x64DF4C0, 0x1680CAB),
    (648, 9, "drop_slow", 0x64E4FA0, 0x5A8B3E0),
    (656, 4, "_Unwind_Resume", 0x63F0A50, None),
]


def stage(tmp):
    crate = tmp/"harness"
    shutil.copytree(POLL/"harness", crate)
    toml = crate/"Cargo.toml"
    toml.write_text(toml.read_text().replace("../../../../src/", str(ROOT/"src")+"/"))
    base = crate/"base/src/lib.rs"
    s = base.read_text()
    s = s[:s.index("#[repr(C)]\npub struct Block")] + (HERE/"base.rs").read_text() + s[s.index("impl Drop for Body"):]
    s = s.replace("Body::Short(x) => &x.header", "Body::Short(x) => &x.first.header")
    base.write_text(s.replace("Body::Short(x)) => x.header.round", "Body::Short(x)) => x.first.header.round"))
    stream = crate/"home/src/stream.rs"
    s = stream.read_text()
    s = s[:s.index("    /// Stand-in for 0x5a89540")] + (HERE/"admit.rs").read_text() + s[s.index("    async fn wait"):]
    s = s.replace("F46,", "F46(String),").replace("F48,", "F48(Round),").replace("Err(Fail::F46)", "Err(Fail::F47)")
    stream.write_text(s.replace("a: [u64; 25]", "blocks: Vec<Signed>, a: [u64; 22]"))
    return stream


def compile_one(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp/"home"), CARGO_BUILD_JOBS="3",
               CARGO_INCREMENTAL="0", RUSTFLAGS=FLAGS)
    subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", tmp/"harness/Cargo.toml", "--target", "x86_64-unknown-linux-gnu",
                    "--target-dir", tmp/"t"], check=True, env=env, cwd=ROOT)
    hits = []
    for path in (tmp/"t").glob("*/release/deps/node_runtime_dec24_wave41-*.home-*.rcgu.o"):
        obj = Object(path.read_bytes())
        for fn in obj.functions():
            if "Stream5admit" not in fn[0][0]:
                continue
            record = W["function"](obj, fn)
            record["unwind"] = W["unwind"](obj.frame(fn[1], fn[2]))
            for ref in record["fields"]:
                if ref["kind"] == 2:
                    _, sym, _ = obj.relocations(fn[1])[fn[2]+ref["offset"]]
                    require(obj.section(obj.syms[sym][2]) == TEXT, "compiler string")
                    ref["symbol"] = re.sub(r"anon\.[a-f0-9]{32}\.", "anon.", ref["symbol"])
            hits.append(record)
    result, = hits
    return result


def rebuild():
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as folder:
        tmp = Path(folder)
        stream = stage(tmp)
        match = compile_one(tmp)
        stream.write_text(stream.read_text().replace("next(x.block.round())", "next(x.block.header().round)"))
        return dict(candidate=match, alternate=compile_one(tmp))


def place(obj, slots):
    result = bytearray.fromhex(obj["body"])
    require(len(result) == SIZE, "body size")
    symbols, refs = {}, []
    for r, (off, kind, part, address, pointee) in zip(obj["fields"], EDGES, strict=True):
        addend = 7 if off == 222 else -4
        require((r["offset"], r["kind"], r["addend"]) == (off, kind, addend), "field")
        require(part in r["symbol"] and symbols.setdefault(r["symbol"], address) == address,
                "symbol binding")
        if pointee is not None:
            require(slots[address] == hex(pointee), "GOT destination")
        require(result[off:off+4] == bytes(4), "nonzero input displacement")
        struct.pack_into("<i", result, off, address + addend - (START + off))
        refs.append(dict(r, address=address, pointee=pointee))
    require(len(symbols) == len(set(symbols.values())), "aliased bindings")
    return bytes(result), refs


def measure(image, builds):
    end = image.fdes[START]["end"]
    require(end == START+SIZE, "FDE")
    target = image.body(START, SIZE)
    frame = W["unwind"](image.frame(START))
    call = image.body(0x5A8982E, 6)
    require(call[:2] == b"\xff\x15" and 0x5A89834+struct.unpack_from("<i", call, 2)[0] == 0x64EBFD0
            and image.slots[0x64EBFD0] == hex(START), "poll to admission")
    pos = image._offset(".rodata", 0x93BA20)
    require(image.data[pos:pos+len(TEXT)] == TEXT, "cap diagnostic")
    for _, kind, _, dest, got in EDGES:
        if got is not None or (kind == 4 and dest != 0x63F0A50):
            require((got or dest) in image.fdes, "helper FDE")
    scores = {}
    for variant, expected in [("alternate", [*range(128, 141), 144, 147]), ("candidate", [])]:
        obj = builds[variant]
        require(obj["unwind"] == frame, "unwind")
        placed, refs = place(obj, image.slots)
        score = bp.compare(bytes.fromhex(obj["body"]), target, obj["fields"])
        require(score["non_relocation_difference_offsets"] == expected, "non-field differences")
        require([i for i, b in enumerate(placed) if b != target[i]] == expected, "placement")
        scores[variant] = score
    return dict(target_sha256=SHA256, start=START, end=end, caller=0x5A8982E, slot=0x64EBFD0,
                unwind=frame, fields=refs, comparisons=scores, placed_sha256=sha256(placed).hexdigest()), placed


def controls(image, obj, placed):
    target = image.body(START, SIZE)
    mask = {i for r in obj["fields"] for i in range(r["offset"], r["offset"]+4)}
    for pos in range(SIZE):
        bad = bytearray(placed)
        bad[pos] ^= 1
        result = bp.compare(bad, target, obj["fields"])
        require(not result["raw_equal"] and result["relocation_qualified"] == (pos in mask),
                "mutation classified incorrectly")
    for field in obj["fields"]:
        moved = dict(field, offset=field["offset"]+1)
        wrong = [moved if r == field else r for r in obj["fields"]]
        try:
            place(dict(obj, fields=wrong), image.slots)
        except ValueError:
            continue
        raise ValueError("accepted displaced operand")
    print("Detected", SIZE, "changed bytes and", len(obj["fields"]), "shifted operands")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_target()
    path = HERE/"compiler.json"
    builds = rebuild() if args.rebuild else json.loads(path.read_bytes())
    record, body = measure(image, builds)
    for file, value in [(path, builds), (HERE/"records.json", record), (HERE/"placed.bin", body)]:
        raw = value if isinstance(value, bytes) else (json.dumps(value, indent=2)+"\n").encode()
        if args.write:
            file.write_bytes(raw)
        require(file.read_bytes() == raw, file.name)
    print("RE-012 #3927 node #115 Linux x86-64", SHA256)
    print(hex(record["caller"]), "via", hex(record["slot"]), "to", hex(START), hex(record["end"]))
    for name, result in record["comparisons"].items():
        print(name, result["raw_equal_bytes"], "raw equal before placement, fixed differences",
              result["non_relocation_difference_offsets"])
    print("Placed", len(record["fields"]), "fields,", len(body), "bytes equal, unwind equal")
    controls(image, builds["candidate"], body)


if __name__ == "__main__":
    check_manifest()
    main()
