"""RE-001 #3906. Full out_recver capture cleanup, including both data operands."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-lock-finalizers")
import compare as arc

VA, END = 0x5a4e800, 0x5a4ea96
TAG = "drop_in_place$LT$main..Capture$GT$"
NAME = ("9drop_slow", 0x64e6f40, 0x5a8ddb0)
LOG = ("9drop_slow", 0x64e7208, 0x5a8c110)
COUNT = ("main..Count", 0x5a56e20, None)
SUBS = ("9drop_slow", 0x64e72c0, 0x5a8c530)
B = ("9drop_slow", 0x64e7260, 0x5a8e320)
FOUR = ("main..Four", 0x5a4e6a0, None)
THREE = ("main..Three", 0x5a56f00, None)
HASH = ("9drop_slow", 0x64e72c8, 0x5a8f2e0)
FIELDS = {
    50: (".Lanon", 0x457d30, None), 64: (".Lanon", 0x457d20, None),
    97: ("9drop_slow", 0x64e6f20, 0x5a8ca60), 123: NAME, 149: LOG, 158: COUNT,
    184: SUBS, 202: ("9drop_slow", 0x64e7258, 0x5a8e800), 222: B, 231: FOUR,
    343: ("10dying_next", 0x51dc470, None), 363: THREE, 401: HASH, 446: B,
    457: arc.PANIC, 496: NAME, 522: LOG, 531: COUNT, 572: SUBS,
    580: ("drop..Guard", 0x5a4dd90, None), 589: FOUR, 598: ("BTreeMap", 0x5242510, None),
    615: THREE, 644: HASH, 652: arc.RESUME, 658: arc.PANIC,
}


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 | How does out_recver release its remaining capture?', '', 'Foundation, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference main 7e579f4337d4c8de91003d1e45e30d9a578f35cd with the sibling', 'dual-observers and subscriber-drops models. One rust-core dependency', 'comparison. No gate claim or captured execution.', '', '## Reproduce', '', 'From the repository root on Linux x86-64 with Rust 1.95.0, pyelftools 0.33', 'and the vendored build prerequisites, run', '', '```sh', 'd=research/work-items/RE-001-node115-foundation-out-capture', '(cd "$d" && sha256sum -c MANIFEST.sha256)', 'python3 "$d/check.py" >work/out-capture.log', 'cmp "$d/offline.log" work/out-capture.log', 'objdump -d -Mintel --start-address=0x5a4e800 --stop-address=0x5a4ea96 artifacts/node/115/hl-node', 'objdump -s --start-address=0x457d20 --stop-address=0x457d40 artifacts/node/115/hl-node', 'make verify catalogue-check', '```', '', 'Initial registration uses `python3 "$d/check.py" --register` followed by', '`make catalogue`. [build.sh](build.sh) gives all options. The two builds', 'share locked offline Cargo dependencies and each recompiles the Rust', 'inputs, including the RE-008 batch-17 message model, lock registration,', 'Tokio sender, and [dual-observers](../RE-001-node115-foundation-dual-observers/)', 'layouts. They link with ThinLTO, 16 main codegen units, cold threshold 75', 'and force-import-all. Rustc exited zero but LLVM printed 635 failed', 'external import diagnostics per build. See [offline.log](offline.log)', 'for samples and work/re001-out-capture/{first,repeat}/diagnostics.log', 'after replay for full output. Without the import option the function', 'measured 667 bytes. No probe executable was run.', '', '## Evidence', '', 'The .text FDE at 0x13a6f50 covers [0x5a4e800, 0x5a4ea96) in ELF VAs.', 'Four direct calls at 0x5a5cd36, 0x5a5cd4c, 0x5a5cd80 and 0x5a5cd9d', 'resolve the Tail edge in [launch-drops](../RE-001-node115-foundation-launch-drops/).', 'The other opaque drop there is covered by [out-receiver](../RE-001-node115-foundation-out-receiver/).', '', 'The first 75 bytes write two zeroed 16-byte halves to +0xd8 then +0xc8,', 'then replace them from 0x457d30 and 0x457d20. The resulting 32 bytes', 'start with 1 followed by 31 zeroes. The model uses a volatile aggregate', 'store, a compiler fence and an ordinary assignment. The stores establish', 'neither the original Rust primitive nor the purpose of the buffer.', '', 'The subsequent release order is independent of field offset. The pointer at', '+0xc0 uses 0x5a8ca60, +0xa0 uses 0x5a8ddb0 and +0xa8 uses 0x5a8c110.', 'The +0x60 pair calls 0x5a56e20 before +0xb0 releases through 0x5a8c530.', 'Then +0 and +8 use 0x5a8e800 and 0x5a8e320. The +0x28 group calls', '0x5a4e6a0 before the +0x10 tree loop through 0x51dc470. The +0x88 group', 'calls 0x5a56f00 before the final +0xb8 tail release through 0x5a8f2e0.', 'Cleanup can instead call 0x5a4dd90 for the pair and 0x5242510 for the tree.', '', '## Comparison and limits', '', '[main.rs](main.rs) models this prefix with one scoped guard per field.', 'The guards implement the inferred release order during normal return and', 'unwind. The original source structure and total enclosing type size are', 'unknown. [shared.rs](shared.rs) instantiates seven Arc payloads in a', 'separate crate. The compile-time offsets describe the layout witness.', '', '[body.bin](body.bin) preserves the linked bytes. Both builds reproduce', 'the function, its relocations, exact CFI and LSDA (target 0x3e6a2c).', '577/662 bytes match raw, 558/558 outside 26 four-byte PC32, PLT32 and', 'GOTPCREL fields. One relocation-qualified window, zero raw-identical or', 'unmatched. [windows.json](windows.json) records every field and binding.', 'Replay checks both data addresses and contents, direct and GOT bindings,', 'RELATIVE addends and the unwind PLT. It rejects truncation, extension', 'and all 662 code and 32 data low-bit flips.', '', 'The first exploratory model with a plain hash tail matched text outside', 'fields but missed the LSDA. The lock-bearing hash and other recovered', 'payloads in this build match both. The helper checks remain diagnostic.', 'Four Arc finalizers and the counted sender and three-Arc group differ', 'in length. The tree iterator differs even at equal length. The equal', '103-byte pair and 199-byte group still need transitive operand checks.', 'No extra helper credit. Vtables, CIE/personality, original crate graph,', 'other data, whole-ELF placement and behavior remain open. Next resolve', 'the last-reference slot 0x64e6f10 inside 0x5a56f00.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['14ecd894845de575e99d03b8d9503fec9e3f5d2a09e9abd0f0417eb0eb436d25  README.md', 'a3e9aa18f4d8323ee21d7f01c613a50f15b32e1855cc2e7d84ae2a2434f8e869  body.bin', '2d77452d7c51aa0140329c34afb84d994cc6c92f5e1882371f0218a3fa35efcc  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '4bedaf8e64d2fd1c9fd6943462ed0c826e2462e5ab7b03145d39c8de61e8b224  main.rs', '880818ea20007f7146bab2440c0ce198bd12e47c2a2a7f62592079b50e020cda  offline.log', 'cf5baf64576b08b9a39a1959c8d4a9c3299bf3afbb70f142969685f09fae6e69  shared.rs', 'e3666c77ce3a60c89549b02fd501d2fb6176e889b98a4ab368e3a37091b95426  windows.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def locate(img):
    pc, = [p for p, (name, _) in img.functions.items() if TAG in name]
    return pc


def compare(src, repeat, target):
    pc = locate(src)
    a, b = src.body(pc), target.body(VA)
    assert locate(repeat) == pc and src.functions[pc] == repeat.functions[pc]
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
                   bindings=bindings, data_sha256=arc.digest(data), cfi=cfi.hex(), lsda=lsda.hex())


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use check.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    assert arc.digest(target.data) == arc.SHA
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    caller = 0x5a5cd10
    b = target.body(caller)
    for off in (0x26, 0x3c, 0x70, 0x8d):
        assert b[off] == 0xe8 and arc.destination(b, caller, off+1) == VA
        print("direct", hex(caller+off), b[off:off+5].hex(), hex(VA))
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    arc.OUT = Path("work/re001-out-capture")
    src, repeat = map(arc.Build, ("first", "repeat"))
    elf = arc.ELFFile(arc.BytesIO((arc.OUT / "plain").read_bytes()))
    size, = [s["st_size"] for s in elf.get_section_by_name(".symtab").iter_symbols() if TAG in s.name]
    assert size == 667
    print("without force-import-all", size)
    for mode in ("first", "repeat"):
        lines = (arc.OUT / mode / "diagnostics.log").read_text().splitlines()
        print(mode, "compiler diagnostics", len(lines), "sample", sorted(set(lines))[:2])
    a, rec = compare(src, repeat, target)
    binary, ev = HERE / "body.bin", HERE / "windows.json"
    result = dict(target_sha256=arc.SHA, windows=[rec])
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: a}
    row = dict(id="node115-foundation-out-capture-5a4e800",
               label="out_recver ordered capture teardown, layout witness",
               component="foundation", dependency="rust-core", target="node115",
               start=VA, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=arc.digest(a)),
               source_kind="rustc 1.95.0 ThinLTO drop glue with Tokio 1.53.1 and batch-17 message model",
               boundary_basis="Complete .text FDE with four incoming calls and matching CFI and LSDA",
               evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", 0, "relocations"]))
    registry = arc.load()
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < row["end"] and w["end"] > VA]
    pins = {str(k): arc.digest(v) for k, v in files.items()}
    if "--register" in sys.argv:
        assert overlaps in ([], [row]), [w["id"] for w in overlaps]
        for path, data in files.items():
            path.write_bytes(data)
        arc.upsert_windows([row], shard=arc.SHARD, evidence=pins)
    else:
        assert overlaps == [row] and all(path.read_bytes() == data for path, data in files.items())
        assert all(registry["evidence_sha256"][k] == v for k, v in pins.items())
    print("one rust-core FDE", len(a), "raw", rec["raw_equal_bytes"], "outside", rec["unmasked_equal_bytes"])


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
