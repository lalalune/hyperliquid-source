"""Join node #115 task constructors to poll, drop and cross-unit channel operations."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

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

PROBE = runpy.run_path(str(HERE/"compile.py"))
ROOT, TASKS, require = (PROBE[k] for k in ("ROOT", "TASKS", "require"))
VT = runpy.run_path(str(HERE.parent/"RE-012-i3927-debug-vtables/verify.py"))
from unwind_compare_115 import SHA256, load_target
import byte_progress as bp

SHARD = ROOT/"research/data-windows/fp-node-runtime-scheduled-tasks.json"
CHANNEL = PROBE["PROBE"]/"node/src/channel.rs"
CALLEES = {
    "stream": {"send": (370, 0x2CEE110), "receive": (452, 0x2CDDEB0)},
    "client": {"send": (391, 0x2CED920), "receive": (477, 0x2CE0F40)},
}


def code(image, obj, addr, expected):
    body = bytes.fromhex(obj["body"])
    size = image.fdes[addr]["end"] - addr
    target = image.body(addr, size)
    frame = PROBE["SOURCE"]["unwind"](image.frame(addr))
    diff = [k for k in frame if frame[k] != obj["unwind"][k]]
    rec = dict(address=addr, compiled=len(body), size=size, target_sha256=sha256(target).hexdigest(),
               unwind=frame, unwind_differences=diff)
    if len(body) != size:
        require(not expected, "wrong extent")
        return dict(rec, result="extent mismatch")
    fields = []
    for ref in obj["fields"]:
        if ref["kind"] == 22:
            pos = ref["offset"]
            require("7CONTEXT" in ref["symbol"] and ref["addend"] == -4 and
                    struct.unpack_from("<i", target, pos)[0] == -0x1130, "TLS context")
            ref = dict(ref, relaxation="gottpoff-ie-le")
        fields.append(ref)
    score = bp.compare(body, target, fields)
    require(score["relocation_qualified"] == expected, f"unexpected code comparison {addr:#x}")
    require(not expected or not diff, "unwind")
    return dict(rec, comparison=score, result="matched" if expected else "instruction mismatch")


def channel(image, task, table):
    poll = TASKS[task][-1]
    body = image.body(poll, image.fdes[poll]["end"] - poll)
    result = {}
    for key, (field, dest) in CALLEES[task].items():
        obj = table["callees"][key]
        ref, = [r for r in table["methods"][1]["fields"] if r["offset"] == field]
        require(obj["site"] == field and obj["name"] == ref["symbol"] and body[field-1] == 0xE8 and
                VT["displacement"](body, poll, field) == dest, "poll call")
        require((ref["kind"], ref["addend"]) == (4, -4), "poll PLT32")
        if key == "receive":
            require([r["offset"] for r in obj["fields"] if r["kind"] == 22] == [20, 403], "TLS sites")
        result[key] = dict(field=field, **code(image, obj, dest, key == "receive"))
    return result


def compare(image, dyn, builds):
    rows, blob, windows = [], bytearray(), []
    evidence = str((HERE/"records.json").relative_to(ROOT))
    for task, (start, size, offsets, addr, cap, drop, poll) in TASKS.items():
        source = bytes.fromhex(builds["builders"][task]["body"])
        require(source == struct.pack("<4Q", 0, cap, 8, 0), "layout")
        pos = image._offset(".data.rel.ro", addr)
        target = image.data[pos:pos+32]
        fields = [dict(offset=o, width=8, kind=8, addend=a) for o, a in ((0, drop), (24, poll))]
        score = bp.compare_data(source, target, fields, dyn, addr)
        require(score["raw_equal"] and score["relocation_qualified"], "task table")
        parent = image.body(start, size)
        for off in offsets:
            require(parent[off-2] == 0x8D and (parent[off-1] & 0xC7) == 5 and
                    VT["displacement"](parent, start, off) == addr, "table LEA")
        runs = {}
        for mode in (["builders"] if task == "disable" else ["builders", "workers"]):
            obj = builds[mode][task]
            require(obj["body"] == source.hex(), "table drift")
            for off in offsets:
                ref, = [r for r in obj["parent"]["fields"] if r["offset"] == off]
                require(ref["kind"] == 2 and ref["addend"] == -4 and
                        ref["symbol"].startswith(".data.rel.ro."), "PC32")
            d, m = obj["methods"]
            require([(x["offset"], x["kind"], x["addend"]) for x in (d, m)] ==
                    [(0, 1, 0), (24, 1, 0)] and "drop_in_place" in d["name"], "absolute slots")
            runs[mode] = dict(parent=code(image, obj["parent"], start, mode == "builders"),
                              drop=code(image, d, drop, True),
                              poll=code(image, m, poll, mode == "workers" or task == "disable"))
            if mode == "workers":
                runs[mode]["calls"] = channel(image, task, obj)
        windows.append(dict(
            id=f"node115-runtime-scheduled-{addr:x}", component="node-runtime", target="node115",
            label=f"{task} task table at {addr:#x}", section=".data.rel.ro", address=addr, size=32,
            target_body_sha256=sha256(target).hexdigest(),
            source=dict(path=str((HERE/"tables.bin").relative_to(ROOT)), encoding="binary",
                        offset=len(blob), length=32, body_sha256=sha256(source).hexdigest()),
            source_kind="Rust 1.95.0 ThinLTO future table with #115 RELATIVE addends",
            boundary_basis="Complete compiler section, RIP-relative LEA, drop and poll FDEs",
            evidence=evidence, relocations=dict(path=evidence, pointer=["tables", len(rows), "relocations"])))
        rows.append(dict(address=addr, role=task, body=source.hex(), relocations=fields,
                         comparison=score, reads=offsets, builds=runs))
        blob.extend(source)
    return rows, bytes(blob), dict(schema_version=1, windows=[], data_windows=windows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_target()
    dyn = VT["dynamic"](image)
    path = HERE/"compiler.json"
    builds = PROBE["rebuild"]() if args.rebuild else json.loads(path.read_bytes())
    rows, blob, shard = compare(image, dyn, builds)
    controls = VT["controls"](rows, dyn)
    records = dict(target_sha256=SHA256, channel_sha256=sha256(CHANNEL.read_bytes()).hexdigest(),
                   tables=rows, controls=controls)
    for file, doc in [(path, builds), (HERE/"tables.bin", blob), (HERE/"records.json", records), (SHARD, shard)]:
        raw = doc if isinstance(doc, bytes) else (json.dumps(doc, indent=2)+"\n").encode()
        if args.write:
            file.write_bytes(raw)
        require(file.read_bytes() == raw, file.name)
    print("RE-012 #3927 Linux x86-64 #115", SHA256)
    print(len(rows), "tables", len(blob), "raw-equal bytes")
    for table in rows:
        print(table["role"], hex(table["address"]), table["reads"])
        for mode, r in table["builds"].items():
            print(mode)
            for f in [r["parent"], r["drop"], r["poll"], *r.get("calls", {}).values()]:
                n = f.get("comparison", {}).get("non_relocation_difference_offsets")
                print(hex(f["address"]), f["compiled"], "/", f["size"], f["result"],
                      len(n) if n is not None else "-", "unwind differences", f["unwind_differences"])
    print("Rejected mutations", controls)


if __name__ == "__main__":
    check_manifest()
    main()
