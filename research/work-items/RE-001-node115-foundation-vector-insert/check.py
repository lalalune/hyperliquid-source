"""RE-001 #3906. Borrowed vector inserts in node #115 with eight-byte and one-byte elements."""
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path[:0] = ["research/work-items/RE-001-foundation-insert-2dc17f0",
                "research/work-items/RE-001-node115-foundation-lock-sender-scope",
                "research/work-items/RE-008-node115-l1map-entry-layouts", "tools"]
import census as c
import rebuild as lock
from verify import rel32_callers
from vaults_registry_i3925 import load, upsert_windows

OTHER = 0x2dc4cf0
MESSAGE, LOC = 0x9171a2, 0x649cc08
FREE, EXPECT = 0x64df4a0, 0x64df770
WORDS = [0x5b73c90, 0x51df460, FREE, 0x51df460, 0x57fa9a0, 0x5160330, 0x57ed940,
        FREE, FREE, 0x51df460, FREE, 0x51df460, 0x51ee7a0, FREE, MESSAGE, LOC, EXPECT,
        MESSAGE, LOC, EXPECT, FREE, 0x63f0a50]


BYTES = [0x5b8ad60, 0x51df460, FREE, 0x51df460, 0x57f60d0, 0x5155810, 0x57ea250,
         FREE, FREE, 0x51df460, FREE, 0x51df460, 0x51efc30, FREE, MESSAGE, LOC, EXPECT,
         MESSAGE, LOC, EXPECT, FREE, 0x63f0a50]


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 | L1Map vector replacement at 0x4dd7d50 and 0x4ddb030', '', 'Foundation, Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Baseline 1bb7ccbaae, using the MIT', '[vector driver and extractor](../RE-001-foundation-insert-2dc17f0/)', 'from the foundation-3 increment on main. Two new layout comparisons.', 'No gate change. No captured executable or probe runs.', '', '## Which values are replaced?', '', 'ELF VAs [0x4dd7d50, 0x4dd8444), one complete .text FDE. Calls at', '0x5584176 and 0x5587286 decode from 0x5582180 and 0x5585290 respectively.', 'Each passes an output buffer at RSP+0x2e0, map at +0x60, key from the top', 'of stack in RDX and replacement at +0xb0. [offline.log](offline.log)', 'retains the call bytes, the operand map, hashes and unwind data.', '', '* 0x4dd7d85 compares the tree length against 32 before demotion.', '  At 0x4dd7f51 a ring search precedes a miss and length >= 64 test for', '  promotion. The ring row index is shifted by five at 0x4dd8135.', '* The tree at 0x4dd8248 uses unsigned qword key ordering. On a hit', '  0x4dd828a copies 24 old bytes out before writing 24 replacement bytes', '  from R14. At 0x4dd82f1 a miss calls 0x51ee7a0. The None return writes', '  the high-bit sentinel at 0x4dd8317. The loop at 0x4dd835d skips zero', '  capacity and multiplies nonzero capacity by eight for deallocation.', '* Both index errors refer to the same mutable access at', '  `base/src/l1_map/entry.rs:64:17`. The Location at 0x649cc08 has the', '  same contents and relocated path as the earlier 0x642faf0. The two', '  operands here are checked against 0x649cc08 specifically.', '', '## Reproduce from the repository root', '', '```sh', 'p=research/work-items/RE-001-node115-foundation-vector-insert', 'out=work/re001-vector-insert', 'bash "$p/build.sh" "$out"', 'python3 -B "$p/check.py" "$out" > "$out/replay.log"', 'cmp "$out/replay.log" "$p/offline.log"', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'objdump -d -Mintel --start-address=0x4dd7d50 --stop-address=0x4dd8444 artifacts/node/115/hl-node', '```', '', '[build.sh](build.sh) uses Linux x86-64 rustc 1.95.0, std, the prior', 'unresolved allocator interface and direct ThinLTO compilation without', 'Cargo. It applies [borrow.py](../RE-001-foundation-insert-2dc2a60/borrow.py)', 'to temporary copies of the [map sources](../RE-001-node115-foundation-l1map-insert-calls/src/l1_map/).', 'The control compiles the prior borrowed vacant path unchanged. Its', "1,773 bytes qualify at 0x2dc4cf0, including that function's LSDA.", 'Forcing inlining of OccupiedEntry::insert into its caller changes when', 'the vector is loaded. In this instance the occupied bounds failure', 'loads the two cleanup words from R14 at 0x4dd8391. The control already', 'has them in registers. This establishes a sufficient compiler choice,', 'without identifying the original annotation or the application types.', '', 'For the eight-byte variant two builds agree on the extracted object code, relocations, source', 'Locations, helper records, CIE, FDE and LSDA. The 1,780-byte body has', '1,701 bytes equal raw and 1,692/1,692 equal outside 22 four-byte RELA', 'fields (PC32, PLT32 and GOTPCREL, addend -4). All target referents', 'are pinned. Short, extended and all 1,780 one-byte low-bit mutations', 'fail, including in the displacements. Both inserts have a 76-byte LSDA that matches. The', 'CIE agrees excluding its personality reference. FDE range, augmentation', 'length and CFI agree excluding trailing zero padding (four extra bytes', 'in the object). Linked unwind addresses remain open.', '', 'The ring search at 0x57fa9a0 matches raw over 289 bytes. The collector', 'at 0x5b73c90 and vacant insertion at 0x51ee7a0 agree outside fields.', '0x51df460 has 768 differences outside fields at equal length, and', '0x5160330 and 0x57ed940 each exceed the probe by one byte. No helper', 'or control credit here. Transitive calls, data, allocator, original', 'source types and whole-ELF identity remain open. Next compare the', 'dying iterator at 0x51df460 with the other 938-byte implementations.', '', '## Single-byte elements at 0x4ddb030', '', 'Two additional builds change only the vector probe from Vec<u64> to', 'Vec<u8>. At [0x4ddb030, 0x4ddb71c) the tree still uses an unsigned word', 'comparison (0x4ddb528) and the ring still has 32-byte rows. The drop', 'loop now passes the capacity directly to the deallocator at 0x4ddb64c.', 'Both direct calls at 0x5a36dfd and 0x5a36ea1 decode from 0x5a35f50.', 'The 1,772-byte body has 1,693 bytes equal raw, 1,684/1,684 outside 22', 'fields with the same rules as above. It also rejects truncation, extension', 'and all 1,772 single-byte low-bit mutations. Swapping the two candidates', 'fails both comparisons. The two layouts have distinct collectors,', 'searches and insertion callees. The element stride does not establish', 'the original type, including whether the byte container held text.', '', 'The second search at 0x57f60d0 is raw-equal to the same 289 bytes,', '0x5b8ad60 and 0x51efc30 agree outside fields, and 0x5155810 and', '0x57ea250 each exceed the probe by one byte. The same 0x51df460', 'mismatch remains. The packet registers only the two distinct inserts', '(3,552 bytes, 3,394 equal raw, 3,376 equal outside fields). The', '1,773-byte earlier control receives no additional credit.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

def sites(t, start, expected):
    calls = rel32_callers(t.data, start)
    assert calls == expected
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for call in calls:
        parent, = [a for a, r in t.fdes.items() if a <= call < r["end"]]
        code = t.body(parent)
        inst = list(dis.disasm(code[:call+5-parent], parent))[-1]
        assert inst.address == call and inst.bytes[0] == 0xe8
        assert c.destination(inst.bytes, call, 1) == start
        print("caller", hex(parent), hex(call), t.read(call-25, 30).hex())
    return calls


def helpers(t, refs, dests):
    for i, (code, fields, names) in refs.items():
        addr = dests[i]
        target = t.body(addr)
        print("helper", hex(addr), len(code), len(target), c.sha(code), c.sha(target))
        if len(code) == len(target):
            mask = {r["offset"]+j for r in fields for j in range(4)}
            diff = [j for j, (x, y) in enumerate(zip(code, target)) if j not in mask and x != y]
            print("fields", len(fields), "outside differences", len(diff), diff[:8])
            if diff:
                continue
            assert c.operands(target) == {f["offset"]: f["kind"] for f in fields}
            for field, name in zip(fields, names, strict=True):
                off = field["offset"]
                print("  ", off, name, hex(c.destination(target, addr, off)))
    assert refs[4][0] == t.body(dests[4])


def main():
    if not __debug__ or sys.argv[2:] not in ([], ["--register"]):
        raise SystemExit("check.py BUILD_ROOT [--register], assertions required")
    root = Path(sys.argv[1])
    t = lock.Target()
    assert lock.SHA == c.SHA
    print("node115", c.SHA, "capstone", capstone.__version__, "pyelftools", c.elftools.__version__)
    registry = load()
    words = check(t, root, registry, 0x4dd7d50, 0x4dd8444, WORDS, [0x5584176, 0x5587286],
                  "first", "repeat", "", 8)
    small = check(t, root, registry, 0x4ddb030, 0x4ddb71c, BYTES, [0x5a36dfd, 0x5a36ea1],
                  "byte1", "byte2", "byte-", 1)
    assert not c.compare(0x4ddb030, t.body(0x4ddb030), words[0], words[1], WORDS)
    assert not c.compare(0x4dd7d50, t.body(0x4dd7d50), small[0], small[1], BYTES)
    print("swapping the two element sizes fails both comparisons")


def check(t, root, registry, start, end, dests, expected, first_dir, second_dir, prefix, width):
    calls = sites(t, start, expected)
    first = c.extract(root, first_dir)
    assert first == c.extract(root, second_dir)
    code, fields, symbol, names, lsda, cie, fde, refs, locations = first
    assert locations == {15: c.LOCATION, 18: c.LOCATION}
    for slot in [LOC, c.LOCATION]:
        path = t.read(t.relative[slot], 24)
        assert path == b"base/src/l1_map/entry.rs"
        assert t.read(slot, 24) == struct.pack("<QQII", 0, 24, 64, 17)
        print("index", hex(slot), hex(t.relative[slot]), path, 64, 17)
    assert t.read(MESSAGE, 20) == b"Out of bounds access"
    assert t.relative[FREE] == 0x635de30 and t.relative[EXPECT] == 0x1680bd0
    assert t.plt_import(dests[-1]).split("@")[0] == "_Unwind_Resume"
    assert c.operands(code) == {f["offset"]: f["kind"] for f in fields}
    frame = t.fdes[start]
    assert frame["end"] == end and frame["section"] == ".text"
    target = t.body(start)
    assert c.operands(target) == c.operands(code)
    assert c.compare(start, target, code, fields, dests)
    source_names = {}
    for field, name, dest in zip(fields, names, dests, strict=True):
        assert source_names.setdefault(name, dest) == dest
        print("operand", field["offset"], field["kind"], hex(dest), name)
    tc, tf = (c.record(t.data, t.offset(frame[key])) for key in ["cie", "fde"])
    assert tc[:19]+tc[23:] == cie[:19]+cie[23:]
    assert tf[12:17] == fde[12:17] == struct.pack("<IB", len(code), 4)
    assert tf[21:].rstrip(b"\0") == fde[21:].rstrip(b"\0")
    assert t.read(frame["lsda"], len(lsda)) == lsda
    print("CIE", cie.hex(), tc.hex(), "FDE", fde.hex(), tf.hex(), "LSDA", lsda.hex())
    helpers(t, refs, dests)
    other, old_fields, _, _, old_table, *_ = c.extract(root, "control")
    assert c.compare(OTHER, t.body(OTHER), other, old_fields, c.DESTINATIONS["vector"])
    assert t.read(t.fdes[OTHER]["lsda"], len(old_table)) == old_table
    assert len(other) == 1773 and not c.compare(start, target, other, old_fields, dests)
    print("control", hex(OTHER), len(other), c.sha(other), "qualified only at earlier insert")
    for bad in [target[:-1], target+b"\0"]:
        assert not c.compare(start, bad, code, fields, dests)
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        assert not c.compare(start, bad, code, fields, dests)
    print("rejected short, long and", len(target), "single-byte mutations including fields")
    raw = sum(x == y for x, y in zip(code, target, strict=True))
    print(symbol, len(code), "raw", raw, "outside", len(code)-4*len(fields), c.sha(code), c.sha(target))
    record = dict(target_sha256=c.SHA, frame=frame, target_body_sha256=c.sha(target),
                  source_body_sha256=c.sha(code), symbol=symbol, relocations=fields,
                  destinations=dests, references=names, calls=calls, lsda=lsda.hex(),
                  raw_equal_bytes=raw, unmasked_equal_bytes=len(code)-4*len(fields))
    ev, binary = HERE / (prefix+"record.json"), HERE / (prefix+"body.bin")
    row = dict(id=f"node115-foundation-vector-insert-{start:x}", component="foundation",
               label=f"L1Map insert, unsigned word and Vec of {width}-byte elements, occupied insert inlined",
               target="node115", start=start, end=end, target_body_sha256=c.sha(target),
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=c.sha(code)),
               source_kind="rustc 1.95.0 ThinLTO L1Map vector layout with borrowed vacant index",
               boundary_basis="Complete .text FDE, two decoded calls, CFI and LSDA",
               evidence=str(ev), relocations=dict(path=str(ev), pointer=["relocations"]))
    files = {ev: (json.dumps(record, indent=2)+"\n").encode(), binary: code}
    pins = {str(k): c.sha(v) for k, v in files.items()}
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < end and w["end"] > start]
    if "--register" in sys.argv:
        assert not overlaps or overlaps == [row]
        for path, value in files.items():
            path.write_bytes(value)
        upsert_windows([row], shard="research/byte-windows/fp-foundation.json", evidence=pins)
    else:
        assert overlaps == [row]
        assert all(path.read_bytes() == value for path, value in files.items())
        assert all(registry["evidence_sha256"][k] == v for k, v in pins.items())
    return code, fields


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    main()
