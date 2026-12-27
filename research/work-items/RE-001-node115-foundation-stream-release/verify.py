"""Check node #115 release, extra flush and timestamp publication against the writer probes."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
WRITER = HERE.parent / "RE-001-node115-foundation-liner"
liner = runpy.run_path(str(WRITER / "verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

read_at = liner["read_at"]
bucket = liner["bucket"]
Build = liner["shared"]["common"]["Build"]
ROOTS = {
    0x14c3c90: ("RecordWriter5flush", "explicit stream flush", None),
    0x154f2a0: ("drop_in_place$LT$opener..liner..Liner", "stream release", None),
    0x154ea30: ("drop_in_place$LT$core..option..Option", "optional writer release", "rust-core"),
}
CALLEES = {
    0x14c3950: "5Liner6writer",
    0x1533e80: "9flush_buf",
    0x14c4d00: "drop_in_place$LT$std..io..error..Error",
    0x1538380: "drop_in_place$LT$std..io..error..Error",
    0x154ea30: ROOTS[0x154ea30][0],
}


def body(im, a):
    return read_at(im, a, im.exact_fde(a)[1] - a)


def context(im):
    def expect(a, raw, why):
        data = bytes.fromhex(raw)
        require(read_at(im, a, len(data)) == data, why)

    def rel(a):
        return a + 4 + struct.unpack("<i", read_at(im, a, 4))[0]

    def direct(a, target):
        expect(a, "e8", "call")
        require(rel(a+1) == target, "direct destination")

    def indirect(a, slot, target):
        expect(a, "ff15", "indirect call")
        require(rel(a+2) == slot and im.relative()[slot] == target, "indirect destination")

    indirect(0x1548a00, 0x64e0038, 0x14c3c90)
    direct(0x154619a, 0x154f2a0)
    direct(0x154633a, 0x154f2a0)
    direct(0x4e507bc, 0x14c3950)
    direct(0x4e507c4, 0x1533e80)
    direct(0x4e507d8, 0x14c4d00)
    expect(0x1546970, "c683aa00000000", "default")
    expect(0x2af5a02, "c68424fa01000001", "opt in")
    expect(0x51cf3da, "807e2000740a488b35", "setter")
    require(rel(0x51cf3e3) == 0x64e0f88 and im.relative()[0x64e0f88] == 0x64ffe50, "shared flag")
    expect(0x51cf3e7, "c60601", "set true")
    bss = im.named[".bss"]
    require(0 <= 0x64ffe50 - bss["address"] < bss["size"], "initial flag")
    for start, encoder in [(0x4e3b880, 0x50e3c30), (0x4e3d2c0, 0x50e6e50)]:
        require(len(body(im, start)) == 477, "handoff extent")
        indirect(start+64, 0x64e0f80, 0x1546570)
        expect(start+70, "31c0493b4648488b7424687124", "absent stream")
        indirect(start+195, 0x64e0020, 0x14c3b30)
        direct(start+204, 0x4e507b0)
        direct(start+316, encoder)
        expect(start+321, "418b4708418986a4000000498b074989869c000000", "timestamp")
        expect(start+342, "4180beaa000000007437488b05", "local flag")
        require(rel(start+355) == 0x64e0f88, "shared read")
        expect(start+359, "0fb60084c074294c392b7424", "global flag")
        direct(start+374, 0x14c3950)
        direct(start+382, 0x1533e80)
        direct(start+402, 0x14c4d00)
    expect(0x50e3c44, "bf80000000", "capacity")
    direct(0x50e3c7e, 0x5a728d0)
    expect(0x50e3c86, "4885c07418", "encoding result")
    expect(0x50e3d2b, "c604030a49ffc7", "newline")
    direct(0x50e3d40, 0x14c37f0)
    return [dict(start=a, size=len(body(im, a)), sha256=digest(body(im, a)))
            for a in (0x1546000, 0x1546700, 0x4e3b880, 0x4e3d2c0, 0x4e507b0, 0x50e3c30, 0x14c37f0)]


def bind(im, slots, build, name, start, target):
    links = []
    for pos, kind, add, (label, sec, _) in build.operands(".text." + name):
        dest = liner["destination"](target, start, pos)
        symbol = bucket["code_symbol"](build, label, sec)
        require(add == -4 and kind in (4, 9), "displacement")
        edge = dict(offset=pos, destination=dest, symbol=symbol)
        if kind == 4:
            if symbol == "_Unwind_Resume":
                require(bucket["plt_import"](im, dest) == symbol, "unwind")
            else:
                require(dest in CALLEES and CALLEES[dest] in symbol, "call target")
        elif symbol == "close":
            require(slots.get(dest) == "close", "close import")
        else:
            value, = [v for suffix, v in liner["GOT"].items() if symbol.endswith(suffix)]
            require(im.relative().get(dest) == value, "GOT binding")
            edge["resolved"] = value
        links.append(edge)
    return links


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Build a', '0x14c3c90 33 bytes, 24 raw equal', '0x154f2a0 132 bytes, 96 raw equal', '0x154ea30 133 bytes, 105 raw equal', 'Rejected 12 context mutations, all three opcode mutations and 19 operand redirects.', 'Build b', '0x14c3c90 33 bytes, 24 raw equal', '0x154f2a0 132 bytes, 96 raw equal', '0x154ea30 133 bytes, 105 raw equal', 'Rejected 12 context mutations, all three opcode mutations and 19 operand redirects.', 'Previous liner checks', '0x14c3950 354 bytes, 316 raw equal, 11 operands', '0x14c3ac0 103 bytes, 74 raw equal, 8 operands', '0x1565e50 103 bytes, 75 raw equal, 8 operands', '0x1565ec0 120 bytes, 86 raw equal, 9 operands', '0x1500960 23 bytes, 19 raw equal, 1 operands', '0x156d7e0 9 bytes, 5 raw equal, 1 operands', '0x15b6b70 292 bytes, 256 raw equal, 9 operands', '0x14c48d0 133 bytes, 107 raw equal, 7 operands', '0x1533e80 346 bytes, 300 raw equal, 12 operands', '0x15343d0 205 bytes, 189 raw equal, 4 operands', '0x14c4d00 209 bytes, 189 raw equal, 5 operands', '0x1569f30 209 bytes, 189 raw equal, 5 operands', 'Rejected changed entry opcodes, all redirected operands and changed separators.', '     Running tests/daily_liner.rs (work/foundation-wave20-integrated/test-liner/debug/deps/daily_liner-7d4066bf76a19848)', '', 'running 5 tests', 'test generated_suffix_hashes_the_quoted_name ... ok', 'test registrations_release_only_the_key_they_own ... ok', 'test an_unused_stream_opens_when_replaced_or_dropped ... ok', 'test attempts_publish_time_and_the_two_flags_control_extra_flush ... ok', 'test rotates_in_both_directions_and_removes_only_empty_daily_files ... ok', '', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'node115-base 60 passed, 0 failed']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    observations = context(im)
    slots = liner["imports"](im)
    # Compare the three new bodies from one executable build, then check
    # their callees against the already published diagnostic probe bytes.
    builds = [Build(p.read_bytes()) for p in sorted(directory.glob("opener.opener.*rcgu.o"))]
    rows, rebuilt = [], bytearray()
    for start, (marker, method, dependency) in ROOTS.items():
        target = body(im, start)
        build, name, code, masks = next((b, n, s, r) for b in builds for n, (s, r) in b.functions.items()
                                         if marker in n and len(s) == len(target))
        metrics = compare(code, target, masks)
        require(metrics["relocation_qualified"], "opcode")
        links = bind(im, slots, build, name, start, target)
        require(len(links) == len(masks), "mask count")
        rows.append(dict(start=start, end=start+len(code), method=method, dependency=dependency,
                         symbol=name, source_offset=len(rebuilt), source_body_sha256=digest(code),
                         target_body_sha256=digest(target), comparison=metrics, bindings=links,
                         relocations=masks))
        rebuilt.extend(code)
    previous = json.loads((WRITER / "records.json").read_bytes())
    require(previous["target_sha256"] == SHA256, "prior digest")
    source = bytes.fromhex((WRITER / "rebuilt.hex").read_text())
    checks = []
    for start in (0x14c3950, 0x1533e80, 0x14c4d00, 0x1538380):
        old = 0x14c4d00 if start == 0x1538380 else start
        row, = [r for r in previous["records"] + previous["rechecked"] if r["start"] == old]
        offset = row["source_offset"]
        target = body(im, start)
        own = source[offset:offset+len(target)]
        require(digest(own) == row["source_body_sha256"], "prior bytes")
        result = liner["check"](im, dict(row, start=start, end=start+len(target)), own)
        checks.append(dict(start=start, source=old, comparison=result, target_sha256=digest(target)))
    counts = Counter(link["destination"] for row in rows for link in row["bindings"])
    require(counts == {0x14c3950: 2, 0x1533e80: 3, 0x14c4d00: 2, 0x1538380: 1, 0x154ea30: 2,
                       0x64dfe78: 2, 0x64df4a0: 4, 0x64df4c0: 1, 0x63f0a50: 2}, "edge set")
    return dict(target_sha256=SHA256, records=rows, rechecked=checks, context=observations), rebuilt


def controls(im, rows, source):
    im.blob = bytearray(im.blob)
    for a, reason in [(0x1548a02, "indirect destination"), (0x154619b, "direct destination"),
                      (0x1546976, "default"), (0x2af5a09, "opt in"), (0x51cf3e9, "set true"),
                      (0x4e3b8d1, "absent stream"), (0x4e3b9cf, "timestamp"), (0x4e3b9de, "local flag"),
                      (0x4e3d2c0+364, "global flag"), (0x50e3c45, "capacity"),
                      (0x50e3c89, "encoding result"), (0x50e3d2e, "newline")]:
        idx = im.offset(a)
        im.blob[idx] ^= 1
        try:
            context(im)
        except ValueError as exc:
            require(str(exc) == reason, f"wrong failure at {a:#x}: {exc}")
        else:
            raise ValueError(f"accepted mutation at {a:#x}")
        finally:
            im.blob[idx] ^= 1
    for row in rows:
        begin = row["source_offset"]
        code = source[begin:begin + row["end"] - row["start"]]
        for field in [0] + [link["offset"] for link in row["bindings"]]:
            idx = im.offset(row["start"] + field)
            im.blob[idx] ^= 1
            try:
                liner["check"](im, dict(row, bindings=[dict(offset=e["offset"], target=e["destination"])
                                                       for e in row["bindings"]]), code)
            except ValueError as exc:
                require(str(exc) == ("redirect" if field else "body"), "mutation reason")
            else:
                raise ValueError("accepted code mutation")
            finally:
                im.blob[idx] ^= 1
    print("Rejected 12 context mutations, all three opcode mutations and 19 operand redirects.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image()
    doc, data = verify(image, args.directory)
    for row in doc["records"]:
        print(hex(row["start"]), row["comparison"]["bytes"], "bytes,", row["comparison"]["raw_equal_bytes"], "raw equal")
    controls(image, doc["records"], data)
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", data.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
