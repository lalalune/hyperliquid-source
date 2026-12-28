"""RE-001 #3906. Compare owning iterator cleanup and both typed destinations."""
import json
from pathlib import Path
import struct
import sys

import capstone

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(P.parent / "RE-009-node115-abci-config-readers"))
import harness as h
import byte_progress as bp
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load

# Root, caller, row stride, tree Drop::drop, row slice. Last row is a control.
CASES = [
    (0x29e94b0, 0x29a6b90, 56, 0x24812e0, 0x24af750),
    (0x2de2350, 0x2cf8f20, 88, 0x2483990, 0x24abca0),
    (0x3cf6660, 0x3bca9b0, 88, 0x3938810, 0x452d3a0),
    (0x4355680, 0x4344040, 56, 0x39403e0, 0x4530ce0),
    (0x3cf7320, 0x3bf6950, 56, 0x393bf20, 0x452d8d0),
]
SRC, EV = str(P / "bodies.bin"), str(P / "comparison.json")


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 · Owning iterator cleanup for 88-byte and 56-byte rows', '', 'Foundation allocation, rust-core dependency. Linux x86-64 node #115', '`artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference ea9be65410. Can one build explain the tag-2 cleanup at 0x2de2350', 'and distinguish similar drops by their actual tree and slice callees?', '', '## Evidence', '', 'ELF virtual addresses with exclusive ends. Each row is one complete', '.eh_frame FDE. Calls are decoded from the enclosing caller FDE start.', 'The last row is excluded.', '', '| Extent | Direct calls | Stride | Tree | Slice | Raw equal |', '|---|---|---:|---|---|---:|', '| 0x29e94b0..0x29e958a | 0x29a9c93, 0x29a9d4c | 56 | 0x24812e0 | 0x24af750 | 186 |', '| 0x2de2350..0x2de242a | 0x2cf9c0d | 88 | 0x2483990 | 0x24abca0 | 186 |', '| 0x3cf6660..0x3cf673a | 0x3bcad32 | 88 | 0x3938810 | 0x452d3a0 | 189 |', '| 0x4355680..0x435575a | 0x4344c9e | 56 | 0x39403e0 | 0x4530ce0 | 189 |', '| 0x3cf7320..0x3cf73fa | 0x3bf92e0 | 56 | 0x393bf20 | 0x452d8d0 | 189 |', '', 'At +8 the first dword is compared with 2. Other values tail jump at', '+72 to the tree helper. The tag-2 arm reads capacity, buffer, head', 'and length at +8, +16, +24 and +32. It handles zero length separately', 'and splits a wrapped range at capacity. Calls at +106 and +117 drop', 'the two slices. If the first unwinds, the landing pad at +170 calls', 'the slice helper at +179 for the remaining part. Zero capacity skips', 'the release. The allocation size scales by 88 or 56. The release', 'and double-panic slots resolve to 0x635de30 and 0x1680cab.', '', '## Interpretation and comparison', '', '[it81.rs](it81.rs) uses the MIT layout carriers from', '[dispatch rows](../RE-001-node115-dispatch-rows/probe.rs) and the', "repository L1Map. The enum models the hybrid map's owning iterator", 'as in [RE-010](../RE-010-i3912-l1map-iterator-drops/README.md).', 'The 88-byte pair contains a 40-byte callback key and a 48-byte tagged', 'value. The 56-byte pair uses a 24-byte key and a map of the first pair.', 'Names, payloads and callback semantics remain inferred.', '', 'Two unlinked STT_FUNC bodies in bodies.bin qualify at four placements,', '750/872 bytes raw and 744/744 stable. Each masks five four-byte PLT32', 'and three four-byte GOTPCREL fields with addend -4. The checker also', 'requires every linked destination. comparison.json records raw target', 'bytes, symbols, hashes, field offsets, callees and frames. The tree', 'and slice symbols actually referenced by the two compiled functions', 'qualify independently at all eight destinations. CIE with normalized', 'personality, CFA and LSDA agree for all twelve FDEs. The four roots', 'have 132 LSDA bytes. Already registered helpers receive no new credit.', '', 'At 0x3cf7320 the same 56-byte model passes the parent comparison and', 'unwind check but fails both helper extents (430 vs 985 and 388 vs 308).', 'Try the 20-byte key and nested result layouts suggested by the sysroot', 'registrations at 0x393bf20 and 0x452d8d0. Deeper helper targets,', 'callback tables, linked placement, complete caller coverage, component', 'denominator and whole-ELF identity remain open. No gate change.', '', '## Reproduce', '', 'At the repository root with rustc 1.95.0 (59807616e, LLVM 22.1.2),', 'Python 3.12.3 and Capstone 5.0.7, use fresh directories. build.sh uses', 'the locked vote-map allocator dependency offline, ThinLTO, 16 codegen', 'units, overflow checks, v0 names, opt-level 3 and linker=true. No probe', 'or captured executable is run. The comparison rejects short bodies,', 'short FDEs and a low-bit flip at every byte position of each parent.', '', '```sh', 'p=research/work-items/RE-001-node115-owning-iter-2de2350', 'for i in a b; do bash "$p/build.sh" "work/clean81$i"; done', 'python3 -B "$p/check.py" work/clean81a work/clean81b | diff -u "$p/offline.log" -', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 -B tools/byte_window_overlaps.py', 'make verify catalogue-check', '```', '', 'Append `--write` to check.py to regenerate the binary and report.', 'This build supplies the baseline for the capacity reload experiment', 'at 0x4ded240 and 0x562dd40. All four accepted placements already exist', 'in the owned-map-row88 and L1Map owned iterator shards. Use', '`--check-prior` to verify both hashes and extents. No new registration.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['517d1683f5b6fd7b54ef61e6ebb6214460d47bbae34d5a505c38d4ad76c9050d  README.md', '23b57427da937bb7edab98b2f9c767b8be83deb42c2356e58c7b22d464dd5735  build.sh', 'd65eb8f3acd1ab029834b2f143f5e37dcb9043fbac35e3160728b04f6c0d096a  it81.rs', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '8b62c3f4d4c238992eaf37c9a6066c3cf0494d63fbd2aa945f1967adc6427ecf  bodies.bin', 'c498488473f2779ac1a7047053bbd9aef867d7d1fd3ab59add20b13e9c6d873f  comparison.json', '70ff125adeff37ba0915984f39b54d05fdb932bacf6a44ef55efa42a14983140  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def targets(start, raw, fields):
    return [start + r["offset"] + 4 + struct.unpack_from("<i", raw, r["offset"])[0]
            for r in fields]


def check(directory, image):
    funcs = {}
    for path in sorted(Path(directory).glob("it81.it81.*.rcgu.o")):
        obj = unwind.Object(path.read_bytes())
        for f in h.functions([path], ""):
            assert f.name not in funcs
            funcs[f.name] = f, obj
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bodies = bytearray()
    offsets = {}
    records = []
    for va, caller, size, tree, rows in CASES:
        frame = image.frame(va)
        assert frame["range"] == 218
        raw = image.body(va, 218)
        end = caller + image.frame(caller)["range"]
        calls = [i.address for i in cs.disasm(image.body(caller, end-caller), caller)
                 if i.mnemonic == "call" and i.op_str == hex(va)]
        assert calls
        (root, obj), = [(f, o) for name, (f, o) in funcs.items()
                        if "6Owning" in name and ("5L1Map" in name) == (size == 56)]
        assert len(root.body) == len(raw)
        if size not in offsets:
            offsets[size] = len(bodies)
            bodies.extend(root.body)
        pos = offsets[size]
        assert bodies[pos:pos+218] == root.body
        fields = [dict(r, symbol=x["symbol"]) for r, x in zip(root.relocations, root.fields, strict=True)]
        assert [r["kind"] for r in fields] == [4, 4, 4, 9, 4, 9, 4, 9]
        assert all(r["addend"] == -4 for r in fields)
        names = [r["symbol"] for r in fields]
        assert "8IntoIter" in names[0] and "4Drop4drop" in names[0]
        assert "drop_in_placeST" in names[1] and names[1] == names[2] == names[4]
        assert names[3] == names[5] == "_rjem_sdallocx"
        assert names[6] == "_Unwind_Resume" and "panic_in_cleanup" in names[7]
        expected = [tree, rows, rows, 0x64df4a0, rows, 0x64df4a0, 0x63f0a50, 0x64df4c0]
        for r, dest in zip(fields, expected, strict=True):
            r["destination"] = dest

        def accepts(code):
            return (len(code) == 218 and bp.compare(root.body, code, root.relocations)["relocation_qualified"]
                    and targets(va, code, fields) == expected)

        assert accepts(raw) and not accepts(raw[:-1])
        for i in range(218):
            bad = bytearray(raw)
            bad[i] ^= 1
            assert not accepts(bad)
        compiled = obj.frame(root.index, 0)
        assert unwind.cause(compiled, frame) == "equal"
        assert unwind.cause(dict(compiled, range=217), frame) == "range"
        helpers = []
        for addr, name in zip((tree, rows), names[:2], strict=True):
            f, obj = funcs[name]
            target = image.frame(addr)
            code = image.body(addr, target["range"])
            cause = unwind.cause(obj.frame(f.index, 0), target)
            comparison = None
            if len(code) == len(f.body):
                comparison = bp.compare(f.body, code, f.relocations)
                assert comparison["relocation_qualified"] and cause == "equal"
            helpers.append(dict(start=addr, end=addr+len(code), symbol=name, length=len(f.body),
                                source_sha256=h.sha(f.body), target_sha256=h.sha(code), unwind=cause,
                                comparison=comparison, fields=f.relocations,
                                destinations=targets(addr, code, f.relocations) if comparison else None))
        qualified = all(r["comparison"] for r in helpers)
        assert qualified == (va != 0x3cf7320)
        if not qualified:
            assert [r["unwind"] for r in helpers] == ["range", "range"]
        records.append(dict(start=va, end=va+218, caller=caller, caller_end=end, calls=calls,
                            row_size=size, symbol=root.name, source_offset=pos,
                            source_body_sha256=h.sha(root.body), target_body_sha256=h.sha(raw),
                            target_hex=raw.hex(), relocations=fields, fde=frame["fde"],
                            cie=frame["cie"].hex(), cfa=frame["cfa"].hex(),
                            lsda_va=frame["lsda_va"], lsda=frame["lsda"].hex(),
                            comparison=bp.compare(root.body, raw, root.relocations),
                            helpers=helpers, accepted=qualified))
    return bytes(bodies), records


def check_prior(records):
    existing = load()["windows"]
    for r in records:
        if not r["accepted"]:
            continue
        prior, = [w for w in existing if w["target"] == "node115" and w["start"] == r["start"]]
        assert prior["end"] == r["end"]
        assert prior["target_body_sha256"] == r["target_body_sha256"]
        assert prior["source"]["body_sha256"] == r["source_body_sha256"]


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__ and sys.argv[3:] in ([], ["--write"], ["--check-prior"])
    assert Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
    node = h.Node()
    image = unwind.Image(node.data, unwind.TARGET_NAMES)
    slots = {hex(k): node.pointers[k] for k in (0x64df4a0, 0x64df4c0)}
    assert list(slots.values()) == [0x635de30, 0x1680cab]
    body, results = check(sys.argv[1], image)
    assert (body, results) == check(sys.argv[2], image)
    doc = dict(target_sha256=h.SHA256, slots=slots, records=results)
    print("Linux x86-64 node #115", h.SHA256)
    for name, data in [(SRC, body), (EV, (json.dumps(doc, indent=1)+"\n").encode())]:
        if "--write" in sys.argv:
            Path(name).write_bytes(data)
        assert Path(name).read_bytes() == data
        print(name, h.sha(data))
    for r in results:
        c = r["comparison"]
        print(hex(r["start"]), r["row_size"], "raw", c["raw_equal_bytes"], "stable",
              c["equal_non_relocation_bytes"], "helpers",
              [(a["length"], a["end"]-a["start"]) for a in r["helpers"]],
              "accepted" if r["accepted"] else "excluded")
    print("Two builds agree. Short bodies, short frames and every byte mutation rejected.")
    if "--check-prior" in sys.argv:
        check_prior(results)
