"""Rebuild five Entry specializations from the integrated node #115 library."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-call-bindings/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

# Addresses from the entry.rs:64:17 references, with the helper destinations
# decoded independently from the linked instructions (tree, deque).
SPECIALIZATIONS = {
    0x3f14ff0: ("or_default", 0x3707cd0, 0x454cba0),
    0x3f16e60: ("or_default", 0x370bc10, 0x454e0d0),
    0x3f170d0: ("or_default", 0x3710a80, 0x4546c80),
    0x3f174c0: ("or_default", 0x370f880, 0x4548510),
    0x3f18e50: ("or_insert_with", 0x370a030, 0x4547890),
}


def verify(image, build):
    pointers = build.layout_roots()
    records = []
    rebuilt = bytearray()
    for start, (method, tree, deque) in SPECIALIZATIONS.items():
        _, end = image.exact_fde(start)
        offset = image.offset(start)
        target = image.blob[offset:offset + end - start]
        candidates = []
        for name in sorted(build.entries[len(target)]):
            if f"{len(method)}{method}17h" not in name:
                continue
            source, masks = build.functions[name]
            metrics = compare(source, target, masks)
            if not metrics["relocation_qualified"]:
                continue
            bindings = shared["inspect_operands"](image, build, name, start, target)
            calls = {b["source_helper"].split("$")[-1]: int(b["destination"], 16)
                     for b in bindings if "source_helper" in b}
            require(calls == {"12insert_entry": tree, "10insert_mut": deque}, "wrong insertion helper")
            require([b["target_location"] for b in bindings if "target_location" in b]
                    == ["base/src/l1_map/entry.rs:64:17"], "unexpected panic location")
            require(len(bindings) == len(masks) == 5, "unexpected operand count")
            require(any(b.get("literal") == "Out of bounds access" for b in bindings), "message")
            require(any(b.get("expect_failed") == "0x1680bd0" for b in bindings), "expect_failed")
            roots = pointers.get(name, [])
            if method == "or_default":
                require(roots and all(r.endswith("::DEFAULT") for r in roots), "default pointer")
            if not candidates:
                body, relocations, comparison = source, masks, metrics
            require((source, masks) == (body, relocations), "ambiguous source bytes")
            candidates.append(dict(symbol=name, layout_roots=roots, bindings=bindings))
        require(candidates, f"no production match at {start:#x}")
        records.append(dict(start=start, end=end, method=method, candidates=candidates,
                            source_offset=len(rebuilt), source_body_sha256=shared["sha"](body),
                            target_body_sha256=shared["sha"](target), relocations=relocations,
                            comparison=comparison))
        rebuilt.extend(body)
    return records, rebuilt


EXPECTED_VALIDATION_TXT_EXACT = ['0x3f14ff0 or_default 338/357 raw, 2 compatible symbols', '0x3f16e60 or_default 244/263 raw, 1 compatible symbols', '0x3f170d0 or_default 237/256 raw, 1 compatible symbols', '0x3f174c0 or_default 342/361 raw, 1 compatible symbols', '0x3f18e50 or_insert_with 296/315 raw, 1 compatible symbols', 'Rejected changed opcode, same-length message substitution and redirected panic slot.', '9984ae1fc8910cd1f9eaa57728e36e3ce0fa2170b1b27ef35967ef0ac535215d  work/foundation-wave20-integrated/layouts-final-c.o', '0x3f14ff0 or_default 338/357 raw, 2 compatible symbols', '0x3f16e60 or_default 244/263 raw, 1 compatible symbols', '0x3f170d0 or_default 237/256 raw, 1 compatible symbols', '0x3f174c0 or_default 342/361 raw, 1 compatible symbols', '0x3f18e50 or_insert_with 296/315 raw, 1 compatible symbols', 'Rejected changed opcode, same-length message substitution and redirected panic slot.', '9984ae1fc8910cd1f9eaa57728e36e3ce0fa2170b1b27ef35967ef0ac535215d  work/foundation-wave20-integrated/layouts-final-d.o', 'test l1_map::tests::lazy_insert_reads_the_input_only_on_a_miss ... ok', 'test l1_map::tests::small_and_large_entry_operations_match ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '    Checking node-runtime v0.1.0 (<repo>/src/node-runtime)', '    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.55s', '    Checking hl-node v0.1.0 (<repo>/src/hl-node)', '    Finished `dev` profile [unoptimized + debuginfo] target(s) in 5.83s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("object", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image()
    build = shared["Build"](args.object.read_bytes())
    rows, code = verify(image, build)
    for row in rows:
        raw = row["comparison"]["raw_equal_bytes"]
        print(f"{row['start']:#x} {row['method']} {raw}/{row['end'] - row['start']} raw, "
              f"{len(row['candidates'])} compatible symbols")
    shared["check_controls"](image, build, [dict(start=hex(rows[0]["start"]), candidates=rows[0]["candidates"],
                                                size=rows[0]["end"] - rows[0]["start"])])
    encoded = json.dumps(dict(target_sha256=SHA256, records=rows), indent=2) + "\n"
    for filename, content in [("records.json", encoded), ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")


if __name__ == "__main__":
    main()
