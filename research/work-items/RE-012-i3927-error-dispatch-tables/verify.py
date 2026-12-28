"""Replay #115 Debug calls, compiler object tables and the CLI validator failure."""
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
ROOT, CASES, require = (PROBE[k] for k in ("ROOT", "CASES", "require"))
VT = runpy.run_path(str(HERE.parent/"RE-012-i3927-debug-vtables/verify.py"))
from unwind_compare_115 import SHA256, load_target
import byte_progress as bp

SHARD = ROOT/"research/data-windows/fp-node-runtime-error-dispatch.json"
UNWRAP = b"called `Result::unwrap()` on an `Err` value"
# Message, location record and payload offset in the caller's stack frame.
ARGS = {
    "wallet": (0x6020EE, 0x6443FD8, 0x80, b"invalid validator wallet"),
    "server": (0x605542, 0x6447B18, 0x258, UNWRAP),
    "replica": (0x9171F2, 0x649CEE0, 0x18, UNWRAP),
    "command": (0x92A732, 0x64AB508, 0x60, UNWRAP),
}
read = PROBE["B"]["read"]
displacement = VT["displacement"]


def code(image, obj, addr, differences=()):
    body = bytes.fromhex(obj["body"])
    size = image.fdes[addr]["end"] - addr
    target = image.body(addr, size)
    rec = dict(address=addr, compiled=len(body), size=size, target_sha256=sha256(target).hexdigest())
    if "unwind" in obj:
        frame = PROBE["W"]["unwind"](image.frame(addr))
        diff = [k for k in frame if frame[k] != obj["unwind"][k]]
        rec.update(unwind=frame, unwind_differences=diff)
        if size == len(body) and diff:
            require(addr in (0x2AE1360, 0x5631740) and diff == ["cfa"] and
                    bytes.fromhex(frame["cfa"]).rstrip(b"\0") ==
                    bytes.fromhex(obj["unwind"]["cfa"]).rstrip(b"\0"), "unwind change")
    if size != len(body):
        require((addr, len(body), size) == (0x4E00BF0, 652, 796), "unexpected extent")
        return dict(rec, result="extent mismatch")
    score = bp.compare(body, target, obj["fields"])
    require(score["non_relocation_difference_offsets"] == list(differences), f"comparison {addr:#x}")
    return dict(rec, comparison=score, result="instruction mismatch" if differences else "matched")


def prior_constructor():
    packet = HERE.parent/"RE-012-node115-cli-structopt-derive"
    doc = json.loads((packet/"records.json").read_bytes())
    start, size, *_ = CASES["command"]
    row, = [r for r in doc["records"] if r["start"] == start]
    pos = row["source_offset"]
    blob = (packet/"compiled.bin").read_bytes()[pos:pos+size]
    require(doc["target_sha256"] == SHA256 and sha256(blob).hexdigest() == row["source_body_sha256"],
            "retained CLI input")
    return dict(body=blob.hex(), fields=row["relocations"])


def callers(image, dyn, role, parent):
    start, size, fields, addr, *_ = CASES[role]
    require(image.fdes[start]["end"] == start+size, "caller extent")
    msg, loc, stack, text = ARGS[role]
    require(read(image, ".rodata", msg, len(text)) == text, "error message")
    body = image.body(start, size)
    for off in fields:
        ref, = [r for r in parent["fields"] if r["offset"] == off]
        require((ref["kind"], ref["addend"]) == (2, -4), "caller PC32")
        for pos, op, dst in [(off-7, "488d3d", msg), (off, "488d0d", addr), (off+7, "4c8d05", loc)]:
            require(body[pos-3:pos] == bytes.fromhex(op) and
                    displacement(body, start, pos) == dst, "caller LEA")
        payload = (b"\x48\x8d\x54\x24"+bytes([stack]) if stack < 128 else
                   b"\x48\x8d\x94\x24"+struct.pack("<I", stack))
        tail = payload + b"\xbe" + struct.pack("<I", len(text)) + b"\xff\x15"
        call = off + 11 + len(tail)
        require(body[off+11:call] == tail and displacement(body, start, call) == 0x64DF6A0 and
                dyn[0x64DF6A0] == (8, 0x1680C30), "unwrap arguments")
    return dict(message=text.decode(), literal=msg, location=loc, stack=stack, **code(image, parent, start))


def validator(image, dyn):
    def check(va, hx):
        require(image.body(va, len(hx)//2) == bytes.fromhex(hx), f"validator {va:#x}")

    def edge(va, opcode, dest):
        check(va, opcode)
        pos = len(opcode)//2
        require(displacement(image.body(va, pos+4), va, pos) == dest, f"edge {va:#x}")

    for slot, dest in [(0x64AACE0, 0x56202E0), (0x64E0B88, 0x150D640), (0x64E28A0, 0x46EF710)]:
        require(dyn[slot] == (8, dest), "validator slot")
    edge(0x56202E0, "e9", 0x5654920)
    edge(0x5654942, "ff15", 0x64E0B88)
    check(0x5654948, "807c245001")
    edge(0x565494D, "0f85", 0x56549EC)
    check(0x5654953, "488b7c2458488b07ff1066c7442450b300")
    edge(0x565499E, "488d7c2450488d742438ff15", 0x64E28A0)
    edge(0x56549C6, "488d7c2450e8", 0x5630000)
    # The profile signer goes through a different formatter on reader failure.
    edge(0x5654AB1, "ff15", 0x64E0B88)
    edge(0x5654B09, "e8", 0x1456AE0)
    check(0x5655C08, "66c7442460b300")
    edge(0x46EF6E0, "488d05", 0x46DD810)
    edge(0x46DD810, "488b3fff25", 0x64E28A0)
    base = 0x7D8C1C
    edge(0x46EF710, "4883ec380fb707488d0d", base)
    check(0x46EF71E, "486304814801c8ffe0")
    arms = struct.unpack("<418i", read(image, ".rodata", base, 418*4))
    case = base + arms[179]
    require(case == 0x46F259A and arms[178] != arms[179], "validator case")
    edge(case, "488b3e488b4608488b4018488d35", 0x455250)
    check(case+18, "ba100000004883c438ffe0")
    message = read(image, ".rodata", 0x455250, 16).decode()
    require(message == "Parse CValidator", "validator text")
    return dict(callback=0x5654920, display=0x46EF710, tag=179, case=case, message=message)


def cli_drop(image, builds):
    obj = builds["command"]
    addr = 0x5630000
    body = image.body(addr, 842)
    base = 0x927EFC
    require(obj["switches"] == [[0, 32], [624, 83], [728, 429], [872, 367]], "switch layout")
    for origin, field in obj["switches"]:
        require(displacement(body, addr, field) == base+origin, "switch LEA")
    signed = struct.unpack("<225i", read(image, ".rodata", base, 900))
    for i, (expected, actual) in enumerate(zip(obj["cases"], signed, strict=True)):
        origin = max(x for x, _ in obj["switches"] if x <= 4*i)
        require(0 <= expected < len(body) and addr+expected == base+origin+actual, "drop case")
    rec = dict(switch_base=base, checked=len(signed),
               baseline=code(image, builds["baseline"], addr, [300, 301, 381, 382, 449]))
    for name, fields, dest in [("io", [309, 390, 453], 0x5631740), ("nested", [498, 768], 0x563CEC0)]:
        helper = obj["helpers"][name]
        for field in fields:
            ref, = [r for r in obj["methods"][0]["fields"] if r["offset"] == field]
            require(ref["symbol"].removeprefix(".text.") == helper["name"] and ref["kind"] == 4 and
                    body[field-1] == (0xE8 if field == 453 else 0xE9) and
                    displacement(body, addr, field) == dest, "helper call")
        rec[name] = code(image, helper, dest)
    return rec


def compare(image, dyn, builds):
    rows, blob, windows = [], bytearray(), []
    evidence = str((HERE/"records.json").relative_to(ROOT))
    for role, (_, _, offsets, addr, size, align, drop, fmt) in CASES.items():
        obj = builds[role]
        source = bytes.fromhex(obj["body"])
        require(source == struct.pack("<4Q", 0, size, align, 0), "layout")
        target = read(image, ".data.rel.ro", addr, 32)
        fields = [dict(offset=o, width=8, kind=8, addend=a) for o, a in ((0, drop), (24, fmt))]
        score = bp.compare_data(source, target, fields, dyn, addr)
        require(score["raw_equal"] and score["relocation_qualified"], "Debug table")
        d, m = obj["methods"]
        require([(x["offset"], x["kind"], x["addend"]) for x in (d, m)] ==
                [(0, 1, 0), (24, 1, 0)] and "drop_in_place" in d["name"] and "Debug" in m["name"],
                "method slots")
        parent = obj["parent"]
        if role == "command":
            ref, = parent["fields"]
            require(parent["name"] == "erased" and (ref["offset"], ref["kind"], ref["addend"]) ==
                    (6, 2, -4), "CLI table coercion")
            parent = prior_constructor()
        methods = dict(drop=code(image, d, drop), debug=code(image, m, fmt))
        if role == "replica":
            require(obj["isolated"]["name"] == m["name"], "replica formatter")
            methods["isolated"] = code(image, obj["isolated"], fmt)
        windows.append(dict(
            id=f"node115-runtime-error-dispatch-{addr:x}", component="node-runtime", target="node115",
            label=f"{role} error Debug table at {addr:#x}", section=".data.rel.ro", address=addr, size=32,
            target_body_sha256=sha256(target).hexdigest(),
            source=dict(path=str((HERE/"tables.bin").relative_to(ROOT)), encoding="binary",
                        offset=len(blob), length=32, body_sha256=sha256(source).hexdigest()),
            source_kind="Rust 1.95.0 ThinLTO Debug table with #115 RELATIVE addends",
            boundary_basis="Complete compiler section, RIP-relative caller LEA, drop and fmt FDEs",
            evidence=evidence, relocations=dict(path=evidence, pointer=["tables", len(rows), "relocations"])))
        rows.append(dict(address=addr, role=role, body=source.hex(), relocations=fields, comparison=score,
                         reads=offsets, caller=callers(image, dyn, role, parent), **methods))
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
    rec = dict(target_sha256=SHA256, tables=rows, controls=controls,
               validator=validator(image, dyn), cli_drop=cli_drop(image, builds))
    for file, doc in [(path, builds), (HERE/"tables.bin", blob), (HERE/"records.json", rec), (SHARD, shard)]:
        raw = doc if isinstance(doc, bytes) else (json.dumps(doc, indent=2)+"\n").encode()
        if args.write:
            file.write_bytes(raw)
        require(file.read_bytes() == raw, file.name)
    print("RE-012 #3927 Linux x86-64 #115", SHA256)
    print(len(rows), "tables", len(blob), "raw-equal bytes")
    for table in rows:
        print(table["role"], hex(table["address"]), table["reads"])
        for kind in ("caller", "drop", "debug", "isolated"):
            if kind in table:
                log(kind, table[kind])
    print("validator", rec["validator"])
    print("checked", rec["cli_drop"]["checked"], "drop cases")
    for key in ("baseline", "io", "nested"):
        log(key, rec["cli_drop"][key])
    print("Rejected mutations", controls)


def log(key, r):
    print(key, hex(r["address"]), r["compiled"], "/", r["size"], r["result"],
          r.get("comparison", {}).get("non_relocation_difference_offsets", "-"),
          "unwind differences", r.get("unwind_differences", "not compared"))


if __name__ == "__main__":
    check_manifest()
    main()
