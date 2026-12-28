"""RE-001 #3929. Adapted from the MIT foundation-out-capture comparison."""
import csv
import json
from pathlib import Path
import sys

ITEMS = Path("research/work-items")
HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(ITEMS/"RE-001-node115-foundation-out-capture"))
import check as prior

arc = prior.arc
assert __debug__ and arc.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CASES = {
    0x2ab60f0: (0x2ab638b, (0x2ac1ea0, 0x2ab6020, 0x2ac1fb0, 0x2ab5540),
                {0x2aa1170: [0x2aa11a7, 0x2aa1445], 0x2af0660: [0x2af3e97]}),
    0x2c9b240: (0x2c9b4db, (0x2ca5710, 0x2c9b0e0, 0x2ca5960, 0x2c9aa20),
                {0x2c8d400: [0x2c8d437, 0x2c8d6d5], 0x2cbbbe0: [0x2cbf443]}),
}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 — Two local copies of the outbound receiver capture cleanup', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference 474b096195. Foundation allocation, rust-core dependency.', 'Two empty-attribution S3 ledger entries. All addresses are ELF VAs.', 'Static analysis only. No gate claim.', '', '## Evidence', '', 'The [out_recver model](../RE-001-node115-foundation-out-capture/)', 'built a 662-byte function for 0x5a4e800. Its control build without', 'forced imports produced 667 bytes. This packet checks that control', 'against two different FDEs. [windows.json](windows.json) contains', 'the target bytes, FDEs, field offsets, symbols, addends, destinations,', 'CFI and exception tables. [body.bin](body.bin) is the linked Rust', 'STT_FUNC from two builds with identical function bytes.', '', '| Interval, end exclusive | Caller FDE starts | Call sites | Raw | Outside fields |', '| --- | --- | --- | ---: | ---: |', '| 0x2ab60f0..0x2ab638b | 0x2aa1170, 0x2af0660 | 0x2aa11a7, 0x2aa1445, 0x2af3e97 | 567/667 | 563/563 |', '| 0x2c9b240..0x2c9b4db | 0x2c8d400, 0x2cbbbe0 | 0x2c8d437, 0x2c8d6d5, 0x2cbf443 | 567/667 | 563/563 |', '', 'The second caller in each row also constructs the', '[three-listener consensus task](../RE-001-node115-consensus-task-drop/).', 'Both cleanups write zeros at +0xd8 and +0xc8 then copy from', '0x457d30 and 0x457d20, leaving one followed by 31 zero bytes.', 'The first three shared releases use +0xc0, +0xa0, +0xa8. A call', 'for +0x60 precedes the +0xb0 release. The +0x10 tree drain calls', '0x2447f90. The alternate cleanup uses 0x246e3a0.', '', 'Exactly these two complete FDEs match outside 26 four-byte fields.', 'Seven field bindings differ between them. The +0x60 calls at field', 'offsets 158 and 536 select 0x2ac1ea0 or 0x2ca5710. The +0x28 group', 'at 231 and 594 selects 0x2ab6020 or 0x2c9b0e0. The +0x88 group at', '363 and 620 selects 0x2ac1fb0 or 0x2ca5960. The pair cleanup at', '585 selects 0x2ab5540 or 0x2c9aa20. One source body is shared by', 'the two disjoint target placements. No independent second source', 'or additional credit for 0x5a4e800.', '', '## Inference and limits', '', 'Reuse the MIT guard-based Capture and shared Arc payloads from', 'bad123c8d3, with the build and comparator adapted from that packet.', 'The release order, data and helper relationships support compiler', 'drop glue for the same layout in distinct codegen contexts. The', 'original declaration, enclosing type, buffer purpose and actual', 'compiler options remain unknown.', '', 'The comparator checks PC32 constants, PLT32 calls, GOTPCREL slots', 'and their RELATIVE addends, and the unwind PLT. The two 55-byte CFI', 'programs and 88-byte LSDAs match the build. Each placement rejects', 'the sibling bindings, the 662-byte variant, a one-byte shortening', 'and extension, a shortened constant and all 667 code and 32 data', 'low-bit changes. Bindings were read from #115. They do not predict', 'link placement.', '', 'The [log](offline.log) records helper diagnostics. Four Arc', 'finalizers differ in length. The counted sender is 236 versus 270', 'bytes and the three-Arc group 143 versus 148. The 938-byte tree', 'iterator has 766 differences outside fields. The remaining equal', 'helper comparisons lack transitive closure. No helper, vtable,', 'other data, CIE/personality, behavior or whole-ELF credit. Next', 'compare the sender specializations against the consensus task model.', '', '## Reproduce', '', 'From the repository root on Linux x86-64, Python 3.12, Capstone 5,', 'pyelftools 0.33, rustc 1.95.0, locked offline Cargo dependencies.', 'The script builds twice with ThinLTO, 16 main codegen units,', 'overflow checks disabled, cold callsite threshold 75 and linker', 'relocations retained. No probe executable is run.', '', '```sh', 'set -eo pipefail', 'd=research/work-items/RE-001-node115-out-capture-local', 'bash "$d/build.sh"', 'python3 -B "$d/check.py" | diff -u "$d/offline.log" -', '(cd "$d" && sha256sum -c MANIFEST.sha256)', 'objdump -d -Mintel --start-address=0x2ab60f0 --stop-address=0x2ab638b artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x2c9b240 --stop-address=0x2c9b4db artifacts/node/115/hl-node', '```', '', 'Use `--write` on the checker to regenerate the compiled body and', 'comparison record. Use `--register` then `make catalogue` for the', 'two placements.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['5f4f1230fa978d48b2045b996a09576f16a8d90b740fb3565ca9907f45ad91a6  README.md', '0a877eda0c61e95f03a3107368c143163417916b2db7f75861e11e6ab6285768  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '42d1bd35ec9e0d6663fb3676454a31974df2e05501ba7c7b0c93021ba6e6ea82  body.bin', '23ee15ebf0c28c765ba5b15365d07ac3d4a01eb551ad54ffcdc54cc72ba06eb7  windows.json', 'b07b79814bc5dfdcfb2c5c771d7684e50ecb408da5cedde2f05c0b528d0d08f8  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def fields(helpers):
    # The cleanup path shifts by five bytes after the first panic slot.
    local = dict(zip((0x5a56e20, 0x5a4e6a0, 0x5a56f00, 0x5a4dd90), helpers, strict=True))
    local.update({0x51dc470: 0x2447f90, 0x5242510: 0x246e3a0})
    return {off + (5 if off > 457 else 0): (tag, local.get(dest, dest), ref)
            for off, (tag, dest, ref) in prior.FIELDS.items()}


def compare(src, repeat, target, VA, END, FIELDS):
    pc = prior.locate(src)
    a, b = src.body(pc), target.body(VA)
    assert prior.locate(repeat) == pc and src.functions[pc] == repeat.functions[pc]
    assert len(a) == len(b) == END-VA == src.functions[pc][1] and repeat.body(pc) == a
    for img, start in ((src, pc), (repeat, pc), (target, VA)):
        text = arc.ELFFile(arc.BytesIO(img.data)).get_section_by_name(".text")
        assert text["sh_addr"] <= start < start+len(a) <= text["sh_addr"]+text["sh_size"]
    cfi, lsda = arc.unwind(target, VA)
    assert arc.unwind(src, pc) == arc.unwind(repeat, pc) == (cfi, lsda)
    print(hex(VA), hex(END), hex(pc), src.functions[pc][0], arc.digest(a), arc.digest(b))
    print("FDE", hex(target.frames[VA]["fde"]), "CFI", cfi.hex(),
          "LSDA", hex(target.frames[VA]["lsda"]), lsda.hex())
    for img in (src, repeat):
        assert {k-pc for k in img.fields if pc <= k < pc+len(a)} == set(FIELDS)
    mask, rels, bindings, seen = set(), [], [], {}
    for off, (tag, dest, ref) in FIELDS.items():
        kind, name, sym, add = src.fields[pc+off]
        assert src.fields[pc+off] == repeat.fields[pc+off]
        value = arc.destination(a, pc, off)
        assert arc.destination(b, VA, off) == dest and seen.setdefault(dest, value) == value
        left, right = value, dest
        if off in (50, 64):
            assert kind == 2 and add == (12 if off == 50 else -4) and value == sym+add+4
            assert a[off-3:off] == bytes.fromhex("0f1005")
        elif ref is not None:
            assert kind == 9 and add == -4 and src.slots[value] == repeat.slots[value] == sym
            assert target.slots[dest] == ref
            left, right = sym, ref
        elif tag == "_Unwind_Resume":
            assert kind == 4 and add == -4
            for img, addr in ((src, value), (target, dest)):
                j = img.read(addr, 6)
                assert j[:2] == b"\xff\x25" and img.plt[arc.destination(j, addr, 2)] == tag
        else:
            assert kind == 4 and a[off-1] == 0xe8 and value == sym+add+4
            name = name or src.functions[value][0]
        assert tag in name
        if kind != 2 and tag != "_Unwind_Resume" and dest not in [r["target"] for r in bindings]:
            x, y = src.body(left), target.body(right)
            print("helper", hex(left), hex(right), len(x), len(y))
            if len(x) == len(y):
                skip = {k-left+j for k in src.fields if left <= k < left+len(x) for j in range(4)}
                diff = [i for i, (v, w) in enumerate(zip(x, y)) if i not in skip and v != w]
                print("diagnostic only, differing outside fields", len(diff), "first", diff[:8])
        print("field", off, kind, add, name, hex(value), hex(dest), hex(ref) if ref else "-")
        rels.append(dict(offset=off, width=4, kind=kind, addend=add))
        bindings.append(dict(symbol=name, source=value, target=dest, relative_addend=ref))
        mask.update(range(off, off+4))
    assert len(set(seen.values())) == len(seen) and len(mask) == 4*len(FIELDS)
    base = seen[0x457d20]
    assert seen[0x457d30] == base+16
    data = target.read(0x457d20, 32)
    assert data == src.read(base, 32) == repeat.read(base, 32) == b"\x01"+bytes(31)
    print("constant", hex(base), "0x457d20", data.hex())

    def accepts(body, constant):
        return (len(body) == len(a) and constant == data
                and all(x == a[i] for i, x in enumerate(body) if i not in mask)
                and all(arc.destination(body, VA, off) == item[1] for off, item in FIELDS.items()))

    assert accepts(b, data) and not accepts(b[1:], data) and not accepts(b+b"\0", data)
    sibling, = set(CASES) - {VA}
    assert not accepts(target.body(sibling), data)
    assert not accepts(b, data[:-1])
    assert not accepts(target.body(0x5a4e800), data)
    matches = [addr for addr,f in target.frames.items() if f["end"]-addr == len(a)
               and all(x == a[i] for i,x in enumerate(target.body(addr)) if i not in mask)]
    assert set(matches) == set(CASES)
    print("matching outside fields", *map(hex, sorted(matches)))
    for i in range(len(b)):
        bad = bytearray(b)
        bad[i] ^= 1
        assert not accepts(bad, data)
    for i in range(len(data)):
        bad = bytearray(data)
        bad[i] ^= 1
        assert not accepts(b, bad)
    raw = sum(x == y for x, y in zip(a, b))
    print("raw", raw, "of", len(a), "outside", len(a)-len(mask), "rejected body/data flips", len(a), len(data))
    return a, dict(start=VA, end=END, target_body_sha256=arc.digest(b), source_body_sha256=arc.digest(a),
                   raw_equal_bytes=raw, unmasked_equal_bytes=len(a)-len(mask), relocations=rels,
                   bindings=bindings, target_hex=b.hex(), fde=target.frames[VA], data_sha256=arc.digest(data), cfi=cfi.hex(), lsda=lsda.hex())


def main():
    assert sys.argv[1:] in ([], ["--write"], ["--register"])
    target = arc.Image(arc.prior.target_data())
    assert arc.digest(target.data) == arc.SHA
    print("Linux x86-64 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    arc.OUT = Path("work/re001-local-out")
    src, repeat = map(arc.Build, ("first", "repeat"))
    for run in ("first", "repeat"):
        for rs in ("main.rs", "shared.rs"):
            assert (arc.OUT/run/rs).read_bytes() == (prior.HERE/rs).read_bytes()
    md = arc.capstone.Cs(arc.capstone.CS_ARCH_X86, arc.capstone.CS_MODE_64)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        selected = {r[0]:r for r in csv.reader(f, delimiter="\t") if r[0] in {hex(a) for a in CASES}}
    rows, records = [], []
    binary, ev = HERE/"body.bin", HERE/"windows.json"
    for va, (end, helpers, parents) in CASES.items():
        row = selected[hex(va)]
        assert row[:4] == [hex(va), hex(end), "667", hex(target.frames[va]["lsda"])] and not row[-1]
        for parent, sites in parents.items():
            hits = [ip for ip, n, op, arg in md.disasm_lite(target.body(parent), parent)
                    if op == "call" and arg == hex(va)]
            assert hits == sites
            print(hex(parent), "calls", hex(va), "at", *map(hex, hits))
        code, rec = compare(src, repeat, target, va, end, fields(helpers))
        assert rec["unmasked_equal_bytes"] == 563
        rec["parents"] = parents
        index = len(records)
        records.append(rec)
        rows.append(dict(id=f"node115-out-capture-local-{va:x}",
            label="out_recver ordered capture cleanup with local channel and Arc groups",
            component="foundation", dependency="rust-core", target="node115", start=va, end=end,
            target_body_sha256=rec["target_body_sha256"],
            source=dict(path=str(binary), encoding="binary", offset=0, length=667,
                        body_sha256=rec["source_body_sha256"]),
            source_kind="Rust 1.95.0 ThinLTO capture layout model with Tokio and batch-17 messages",
            boundary_basis="Full FDE and STT_FUNC with three incoming calls, matching CFI and LSDA",
            evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows",index,"relocations"])))
    assert len({r["source_body_sha256"] for r in records}) == 1
    assert len({r["target_body_sha256"] for r in records}) == 2
    assert [i for i, (a,b) in enumerate(zip(*[r["bindings"] for r in records], strict=True))
            if a != b] == [5,9,11,17,19,20,22]
    files = {ev:(json.dumps(dict(target_sha256=arc.SHA,windows=records),indent=2)+"\n").encode(),
             binary:code}
    for path, blob in files.items():
        if "--write" in sys.argv:
            path.write_bytes(blob)
        assert path.read_bytes() == blob
        print(path.name, arc.digest(blob))
    if "--register" in sys.argv:
        assert HERE.parent == ITEMS
        current = arc.load()["windows"]
        for row in rows:
            assert all(w["id"] == row["id"] for w in current if w["target"] == "node115"
                       and w["start"] < row["end"] and w["end"] > row["start"])
        arc.upsert_windows(rows, shard="research/byte-windows/dep-rust-core-02.json",
                           evidence={str(k):arc.digest(v) for k,v in files.items()})


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
