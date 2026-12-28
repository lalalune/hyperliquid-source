# SPDX-License-Identifier: MIT
"""RE-012 #3927. Rebuild the complete synchronous gossip reply FDE offline."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
from tempfile import TemporaryDirectory


MANIFEST_EXTERNAL = frozenset(set())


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
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
C = runpy.run_path(str(HERE / "compiler.py"))
PRIOR = C["PRIOR"]
V = runpy.run_path(str(PRIOR / "verify.py"))
U, X, require = V["U"], V["X"], V["require"]
ENTRY, SIZE = V["ENTRY"], 1729
SHARD = ROOT / "research/byte-windows/node-runtime-rpc-reply.json"


def permutation(first, second):
    """Prove that all instructions already exist before the final schedule."""
    before, after = [bytes.fromhex(r["compiler"]["body"]) for r in (first, second)]
    require(first["compiler"]["fields"] == second["compiler"]["fields"], "moved field")
    require(first["frames"] == second["frames"], "changed unwind")
    require(len(before) == len(after) == SIZE, "extent")
    # Move one spill ahead of the tag and postpone one register save.
    expected = (before[:0x67] + before[0x6d:0x72] + before[0x67:0x6d] +
                before[0x72:0x660] + before[0x663:0x66b] + before[0x660:0x663] + before[0x66b:])
    require(expected == after, "unexpected instruction change")
    for code, region in ((before, ((0x67, 6), (0x6d, 5), (0x660, 3), (0x663, 3), (0x666, 5))),
                         (after, ((0x67, 5), (0x6c, 6), (0x660, 3), (0x663, 5), (0x668, 3)))):
        sizes = V["decode"](0, code)[1]
        require(all(sizes[at] == size for at, size in region), "instruction split")


def bind(record, target):
    body = bytearray.fromhex(record["compiler"]["body"])
    require(len(body) == len(target) == SIZE and record["instructions"] == [410, 410], "extent")
    require(record["frames"][0] == record["frames"][1], "unwind")
    decoded, _ = V["decode"](ENTRY, target)
    require(len(decoded) == 19 and decoded == record["model_fields"] == record["target_fields"],
            "ordered destinations")
    raw = [k for k, (x, y) in enumerate(zip(body, target, strict=True)) if x != y]
    fields = []
    stop = 0
    for f, (pos, kind, dest) in zip(record["compiler"]["fields"], decoded, strict=True):
        require((f["offset"], f["kind"], f["addend"]) == (pos, kind, -4) and stop <= pos <= SIZE-4
                and body[pos:pos+4] == bytes(4), "compiler displacement")
        struct.pack_into("<i", body, pos, dest-4-(ENTRY+pos))
        stop = pos+4
        fields.append(dict(f, address=dest))
    return bytes(body), dict(start=hex(ENTRY), length=SIZE, fields=fields, raw_differences=raw,
                             fixed_equal=SIZE-4*len(fields), sha256=sha256(body).hexdigest(),
                             remaining=[i for i in range(SIZE) if target[i] != body[i]])


def window(row):
    return dict(schema_version=1, windows=[
        dict(id="node115-runtime-rpc-reply-5a5dbc0", component="node-runtime", target="node115",
             start=ENTRY, end=ENTRY+SIZE, label="Synchronous gossip RPC reply at 0x5a5dbc0",
             source_kind="Rust 1.95.0, scheduled LLVM IR and two independent move groups, placed RELA",
             boundary_basis="Complete FDE, request task GOT call, normalized unwind and 958 paired replays",
             target_body_sha256=row["sha256"], evidence=str((HERE/"records.json").relative_to(ROOT)),
             source=dict(path=str((HERE/"placed.bin").relative_to(ROOT)), encoding="binary",
                         offset=0, length=SIZE, body_sha256=row["sha256"]))])


def measure(objects):
    image, machine = U.load_target(), X.load_image()
    baseline = json.loads((PRIOR / "records.json").read_bytes())
    sources = baseline["sources"].copy()
    for f, digest in sources.items():
        require(sha256((ROOT / f).read_bytes()).hexdigest() == digest, "probe input")
    for f in (HERE / "compiler.py", PRIOR / "verify.py", PRIOR / "records.json"):
        sources[str(f.relative_to(ROOT))] = sha256(f.read_bytes()).hexdigest()
    results = [V["compare"](image, U.Object(obj)) for obj in objects]
    (plain, _), (early, _), (final, _) = results
    target = image.body(ENTRY, SIZE)
    for record, _ in results:
        require(bytes.fromhex(record.pop("target")) == target, "target")
    require(plain["compiler"]["body"] == baseline["compiler"]["body"] and
            plain["model_fields"] == baseline["model_fields"] and plain["frames"] == baseline["frames"],
            "plain Rust drift")
    permutation(early, final)
    _, negative = bind(early, target)
    code, placed = bind(final, target)
    require(len(negative["remaining"]) == 21 and code == target, "schedule or placement")
    for record, model in results[1:]:
        replay, traces = V["replay"](machine, target, model, record["frames"])
        require(traces == (PRIOR / "cases.jsonl").read_bytes() and
                sha256(traces).hexdigest() == baseline["traces_sha256"], "normal reply traces")
        require(replay["faults"] == baseline["replay"]["faults"], "cleanup traces")
        require(replay["normal"]["target"] == replay["normal"]["model"], "coverage")
    return code, dict(target_sha256=U.SHA256, sources=sources, plain=plain, early=early,
                      compiler_result=final, early_remaining=negative["remaining"], records=[placed],
                      replay=replay, traces_sha256=sha256(traces).hexdigest())


def main():
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        code, packet = measure(C["build"](Path(tmp)))
    row, = packet["records"]
    for path, value in ((HERE / "placed.bin", code), (HERE / "records.json", packet), (SHARD, window(row))):
        data = value if isinstance(value, bytes) else (json.dumps(value, indent=2)+"\n").encode()
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
    print("Linux x86-64 node #115", packet["target_sha256"])
    for key in ("plain", "early", "compiler_result"):
        rec = packet[key]
        print(key, len(rec["compiler"]["body"])//2, "raw equal", rec["raw_equal"],
              "unwind equal", rec["frames"][0] == rec["frames"][1])
    print(hex(ENTRY), "fixed equal", row["fixed_equal"], "placed equal", len(code), "19 fields")
    print("Each schedule:", packet["replay"]["normal"]["cases"], "normal and",
          len(packet["replay"]["faults"]), "cleanup cases, all 410 instructions visited")


if __name__ == "__main__":
    main()
