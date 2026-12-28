# SPDX-License-Identifier: MIT
"""Compare two complete poll methods using the previously recorded admission bindings."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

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
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
C = runpy.run_path(str(HERE / "compiler.py"))
A = C["ADMISSION"]
V = runpy.run_path(str(A / "verify.py"))
require = C["require"]
PRIOR = json.loads((A / "compiler.json").read_bytes())
SAVED = json.loads((A / "records.json").read_bytes())


def inputs(image):
    rows, blob, _ = V["compare"](image, PRIOR)
    require(SAVED["target_sha256"] == V["SHA256"] and SAVED["tables"] == rows and
            blob == (A / "tables.bin").read_bytes(), "admission replay")
    return {row["role"][-1]: row["poll"] for row in rows}


def references(label, poll):
    old = PRIOR["tuned"][label]["methods"][1]
    # Reuse the 74 earlier instruction pairs by compiler offset, including
    # repeats. The additional abort shares the existing panic GOT binding.
    refs = {r["compiler"]: r for r in poll["paired_operands"]}
    rows = []
    for f in old["fields"]:
        if f["kind"] == 22:
            rows.append((f, poll["tls_field"], None, poll["tls_value"]))
        else:
            r = refs.pop(f["offset"])
            rows.append((f, r["target"], r["destination"], r["resolved"]))
    require(not refs and len(rows) == 75 and "panic_in_cleanup" in rows[49][0]["symbol"],
            "admission references")
    rows.insert(54, (rows[49][0], poll["extra_cleanup_field"], *rows[49][2:]))
    return rows


def relax(code, at, value):
    # R_X86_64_GOTTPOFF, initial-exec to local-exec. Preserve the
    # destination register, replacing the load by a signed immediate.
    before = bytes(code)
    rex, opcode, modrm = code[at-3:at]
    require((rex, opcode, modrm & 0xc7) == (0x48, 0x8b, 5) and value == -0x1130,
            "Tokio TLS load")
    code[at-2:at] = bytes((0xc7, 0xc0 | (modrm >> 3)))
    struct.pack_into("<i", code, at, value)
    require(V["bp"].relaxation_bytes(before, code, at, 22, "gottpoff-ie-le") is not None,
            "TLS register")


def compare(image, label, item, poll, extern):
    table, drop, start = V["CASES"][label]
    old = PRIOR["tuned"][label]["methods"][1]
    raw = bytes.fromhex(item["body"])
    end = image.fdes[start]["end"]
    require(item["name"] == old["name"] and start == poll["address"] and
            end-start == len(raw) == 3038, "poll specialization")
    frame = image.frame(start)
    require(item["unwind"] == V["export"](frame) and len(frame["sites"]) == 37, "unwind")
    dec = V["cs"].Cs(V["cs"].CS_ARCH_X86, V["cs"].CS_MODE_64)
    dec.detail = True
    ops = list(dec.disasm(raw, 0))
    fields = item["fields"]
    require(len(ops) == 568 and ops[-1].address + ops[-1].size == len(raw)
            and [n for n, _ in V["operands"](ops)] == [r["offset"] for r in fields]
            and len(fields) == 76, "operand boundaries")
    code, placed, symbols = bytearray(raw), [], {}
    for field, (prior, at, address, resolved) in zip(fields, references(label, poll), strict=True):
        require(field == dict(prior, offset=at) and field["addend"] == -4
                and raw[at:at+4] == bytes(4), "compiler reference")
        if field["kind"] == 22:
            require(at == 0x840 and "7CONTEXT" in field["symbol"], "Tokio context")
            relax(code, at, resolved)
        else:
            require(V["bind"](image, extern, symbols, field, address) == resolved,
                    "binding")
            struct.pack_into("<i", code, at, address + field["addend"] - start - at)
        placed.append(dict(field, address=address, resolved=resolved))
    native = image.body(start, end-start)
    require(code == native, "placed poll")
    # Writer panic unwinds through the mutex. A second failure while
    # releasing a temporary aborts locally, before the outer listener drop.
    handlers = {}
    for offset in (0x769, 0xa5f, 0xa6a, 0xa77, 0xa83, 0xa99):
        landing, = [pad for lo, n, pad, _ in frame["sites"] if lo <= offset < lo+n]
        handlers[hex(offset)] = hex(landing)
    require(list(handlers.values()) == ["0xa40"] + ["0xa8b"]*4 + ["0xbd8"], "lock cleanup")
    return bytes(code), dict(start=start, end=end, table=table, drop=drop, child_flag=poll["child_flag"],
                             fde=image.fdes[start], fields=placed, landing_pads=handlers,
                             raw_equal=sum(a == b for a, b in zip(raw, native, strict=True)),
                             fixed_equal=len(raw) - 4*len(fields) - 3,
                             placed_sha256=sha256(code).hexdigest())


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    items = json.loads((HERE / "compiler.json").read_bytes())
    if args.rebuild:
        scratch = HERE.parents[2] / "work"
        scratch.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as path:
            require(C["rebuild"](Path(path)) == items, "object replay")
        print("Rust and LLVM rebuild agrees")
    image = V["load_target"]()
    polls, extern = inputs(image), V["imports"](image)
    code, rows = bytearray(), []
    print("Linux x86-64 #115", V["SHA256"])
    for label in ("5", "6"):
        body, row = compare(image, label, items[label], polls[label], extern)
        rows.append(dict(row, code_offset=len(code)))
        code.extend(body)
        print(hex(row["start"]), len(body), "bytes,", row["raw_equal"], "equal before placement,",
              row["fixed_equal"], "fixed bytes, 75 references and TLS, 0 differences, unwind equal")
    record = dict(target_sha256=V["SHA256"], records=rows)
    for file, data in (("records.json", (json.dumps(record, indent=2)+"\n").encode()),
                       ("placed.bin", code)):
        if args.write:
            (HERE / file).write_bytes(data)
        require((HERE / file).read_bytes() == data, file)


if __name__ == "__main__":
    main()
