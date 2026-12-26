"""Check both sides of the #115 weighted-comparison call using independent objects."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
fold = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-quorum-fold/verify.py"))
search = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-search/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

Build = fold["shared"]["common"]["Build"]
target_body = fold["target_body"]
CALLER, FIRST, GATE = fold["CALLER"], fold["FIRST"], fold["GATE"]
KEYS, LOOKUP = 0x37c5980, 0x4553fd0


def functions(directory):
    indexed = {}
    for path in sorted(directory.glob("*.o")):
        build = Build(path.read_bytes())
        for symbol in build.functions:
            require(symbol not in indexed, "duplicate definition")
            indexed[symbol] = build
    return indexed


def location(build, section):
    _, length, line, col = struct.unpack("<QQII", build.data[section])
    (pos, kind, addend, (_, name, offset)), = build.operands(section)
    require((pos, kind) == (0, 1), "location path pointer")
    start = offset + addend
    path = build.data[name][start:start + length].decode()
    require(path == str(HERE.relative_to(HERE.parents[2]) / "caller.rs"), "source path")
    require((HERE / "caller.rs").read_text().splitlines()[line - 1][col - 1:].startswith(
        "fold::compare_weights("), "source location")
    return [path, line, col]


def check(image, start, source, fields, links):
    target = target_body(image, start)
    comparison = compare(source, target, fields)
    require(comparison["relocation_qualified"], "code difference")
    for link in links:
        pos = link["offset"]
        dest = start + pos + 4 + struct.unpack_from("<i", target, pos)[0]
        require(dest == link["target"], "redirected operand")
    return comparison


def witness(image, funcs, start, marker, expected, offset):
    name, = [n for n in funcs if marker in n and "closure" not in n]
    build = funcs[name]
    body, fields = build.functions[name]
    links = []
    for operand, spec in zip(build.operands(".text." + name), expected, strict=True):
        pos, kind, addend, (label, section, value) = operand
        index, relocation, dest, substring = spec
        require((pos, kind, addend, value) == (index, relocation, -4, 0), "operand type")
        link = dict(offset=pos, target=dest)
        if kind == 2:
            link.update(source_location=location(build, section),
                        target_location=["base/src/quorum_policy.rs", 72, 9])
        else:
            require(substring in label, "callee name")
            link["symbol"] = label
            if kind == 4:
                other, masks = funcs[label].functions[label]
                target = target_body(image, dest)
                link.update(source_size=len(other), source_hex=other.hex(), relocations=masks,
                            target_size=len(target), target_sha256=digest(target))
                if dest == LOOKUP:
                    link["comparison"] = compare(other, target, masks)
                    require(link["comparison"]["relocation_qualified"] and
                            search["bindings_ok"](dest, target, masks, 0x64dfb50), "deque lookup")
        links.append(link)
    metrics = check(image, start, body, fields, links)
    print(f"{start:#x} {len(body)} bytes, {metrics['raw_equal_bytes']} raw equal, "
          f"{metrics['relocation_bytes']} relocation bytes, {len(links)} bound operands")
    return dict(start=start, end=start + len(body), symbol=name, source_offset=offset,
                source_body_sha256=digest(body), target_body_sha256=digest(target_body(image, start)),
                relocations=fields, comparison=metrics, bindings=links), body


def verify(image, args):
    context = fold["context"](image)
    require(fold["direct"](image, 0x36875bc) == CALLER, "parent edge")
    parent = target_body(image, 0x36874e0)
    context.append(dict(address=0x36874e0, size=len(parent), sha256=digest(parent)))
    slot = search["memcmp_slot"](image)
    caller, raw = witness(image, functions(args.caller), CALLER, "selected_weight_exceeds_two_thirds17h",
                          [(279, 2, 0x6475bd8, None), (292, 4, GATE, "compare_weights17h")], 0)
    first, code = witness(image, functions(args.modules), FIRST, "selected_sum17h",
                          [(24, 4, KEYS, "btree..map..Iter"), (88, 4, KEYS, "btree..map..Iter"),
                           (211, 9, slot, "memcmp"), (327, 4, LOOKUP, "binary_search_by17h")], len(raw))
    a, b = first["bindings"][:2]
    require(a["symbol"] == b["symbol"] and "4next17h" in a["symbol"], "key iterators")
    image.blob = bytearray(image.blob)
    for row, source, controls in [(caller, raw, [0]), (first, code, [0, 0x435171c - FIRST])]:
        for delta in controls + [link["offset"] for link in row["bindings"]]:
            pos = image.offset(row["start"] + delta)
            image.blob[pos] ^= 1
            try:
                check(image, row["start"], source, row["relocations"], row["bindings"])
            except ValueError as exc:
                expected = "code difference" if delta in controls else "redirected operand"
                require(str(exc) == expected, "unexpected control failure")
            else:
                raise ValueError("mutation accepted")
            finally:
                image.blob[pos] ^= 1
    print("Rejected both changed entry opcodes, carry branch and all six operand redirects.")
    return dict(target_sha256=SHA256, records=[caller, first], context=context), raw + code


EXPECTED_VALIDATION_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'build a', '0x3bcad50 304 bytes, 297 raw equal, 8 relocation bytes, 2 bound operands', '0x43516d0 434 bytes, 419 raw equal, 16 relocation bytes, 4 bound operands', 'Rejected both changed entry opcodes, carry branch and all six operand redirects.', 'build b', '0x3bcad50 304 bytes, 297 raw equal, 8 relocation bytes, 2 bound operands', '0x43516d0 434 bytes, 419 raw equal, 16 relocation bytes, 4 bound operands', 'Rejected both changed entry opcodes, carry branch and all six operand redirects.']

def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.txt'

if __name__ == "__main__":
    require(not validation_exact_mismatch((HERE / 'validation.txt').read_text().splitlines()), 'validation.txt exact mismatch')

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("caller", type=Path)
    parser.add_argument("modules", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), args)
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
