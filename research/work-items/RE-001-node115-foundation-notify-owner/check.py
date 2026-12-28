"""RE-001 #3906. Last-reference branch of the out_recver three-pointer group."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-lock-finalizers")
import compare as arc

VA = 0x5a8e8a0
FREE = arc.FREE
WRITER = ("main..Owned", 0x5a4d200, None)
FIELDS = {
    69: FREE, 129: FREE, 160: FREE, 190: FREE, 269: FREE, 290: WRITER,
    350: FREE, 384: FREE, 405: ("RawTable", 0x4ecfb90, None), 426: WRITER,
    434: arc.PANIC, 449: ("RawTable", 0x4ecfb50, None), 478: FREE, 486: arc.RESUME,
}
arc.CASES = {VA: (0x5a8ea8a, "main..Root", 0x5a56f00, 0x64e6f10,
                  "four tables with optional callback and writer", FIELDS)}


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 | What does the repeated slot in the three-Arc group release?', '', 'Foundation, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference main cc6aca87d3, static reads and offline Rust compilation.', 'One rust-alloc layout comparison. No first-party or gate claim.', '', '## Reproduce', '', 'Run from the repository root on Linux x86-64 with Rust 1.95.0, Capstone', '5.0.7, pyelftools 0.33 and the locked offline dependency prerequisites.', '', '```sh', 'd=research/work-items/RE-001-node115-foundation-notify-owner', '(cd "$d" && sha256sum -c MANIFEST.sha256)', 'python3 "$d/check.py" >work/notify-owner.log', 'cmp "$d/offline.log" work/notify-owner.log', 'objdump -d -Mintel --start-address=0x5a8e8a0 --stop-address=0x5a8ea8a artifacts/node/115/hl-node', 'make verify catalogue-check', '```', '', 'For the original registration use `python3 "$d/check.py" --register`', 'and `make catalogue`. [build.sh](build.sh) gives the two independent', 'compilations of main.rs and the control. They share locked Cargo builds', 'of node115-base and the RE-008 sender graph for the allocator. The', 'probe uses ThinLTO, 16 codegen units and a cold callsite threshold of 75.', 'No linked image runs. The original graph and options remain unknown.', '', '## Evidence', '', 'The three-Arc group at +0x88 of the [out_recver capture](../RE-001-node115-foundation-out-capture/)', 'drops via 0x5a56f00. Instructions at 0x5a56f27, 0x5a56f45, 0x5a56f69 and', '0x5a56f80 all reach slot 0x64e6f10. Its RELATIVE addend gives the start', 'of the .text range [0x5a8e8a0, 0x5a8ea8a) covered by FDE 0x13ab744.', 'All coordinates are ELF VAs. See [offline.log](offline.log) for raw', 'instructions, the compiled symbol, binding checks, CFI and LSDA 0x3eb444.', '', 'The finalizer operates on an allocation of 0x218 bytes. Four table', 'deallocations use pointer/mask pairs at +0x140, +0x188, +0x1b8, +0x1e8.', 'Their data strides from the allocation formulas are 40, 32, 20 and 32.', 'After the second table the code frees the buffer at +0x28 and checks', 'the high-bit-only sentinel at +0x40. On the present path it can release', 'another buffer, test +0x78 for null and call through two loads at', '0x5a8e96e. The third table precedes a second sentinel test at +0x90', 'and the 0x5a4d200 call. The fourth precedes the weak decrement.', 'The cleanup edges reach 0x4ecfb90 and 0x4ecfb50. The verifier checks', 'both full helper bodies outside their respective allocator displacements', 'and checks each binding. Both already have registrations and earn no', 'additional credit.', '', '## Comparison and limits', '', 'The [Rust witness](main.rs) uses four standard HashMaps, a String, an', 'optional 80-byte record containing another String and callback, and an', 'optional owned DailyLiner. The field offsets and release order agree.', 'Neither the key/value split nor the callback ABI, lifetime, destination', 'or vtable identity follows uniquely. The writer wrapper models an', 'out-of-line release with a five-byte jump to a 450-byte drop. The target', 'callee measures 360 bytes. Allocator lengths also differ (152 vs 165).', '', 'Both compiled Arc finalizers and their relocations repeat. The CFI and', 'LSDA bytes match. [body.bin](body.bin) and [windows.json](windows.json)', 'retain the unmodified 490 bytes and each field. 448 bytes match raw,', '434/434 outside 14 four-byte PLT32/GOTPCREL operands, with direct and', 'GOT destinations checked by the sibling lock-finalizers comparator.', 'One relocation-qualified, zero raw-identical and zero unmatched among', 'the selected windows. All 490 low-bit flips and short and long inputs', 'fail. A plain optional DailyLiner produces 475 bytes. Remaining work', 'includes the callback origin, writer, allocator, personality, data and', 'whole-image layout. Next trace the store to +0x78 in a constructor.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['ab95523e32df6f826e119d211aa23519e826facc940e363d6acd05f65aca8790  README.md', '57eb2b9d3097a9f06033e9948a9c8f856ed137738f02c7cf7ede2895be2fd776  body.bin', 'd8e51bff6fa14a08f36147e8cf631803d6e37bb20bb9fc6aa52a438ff2484b5f  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '03243415b3e9c17d1c6af9360a5c620c7096404ff2a58beff2f18509c9e137b8  main.rs', '1d1eb8499340c730159e39975e478df4efe77fe8b835993dbfc622672dab2c33  offline.log', '8bf8e28e60ac80853be9e74e78f598bd3d716b11a284747118aa4ae686c41791  windows.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def controls(src, repeat, target, seen):
    for va, off in [(0x4ecfb90, 54), (0x4ecfb50, 49)]:
        pc = seen[va]
        a, b = src.body(pc), target.body(va)
        assert len(a) == len(b) == off+5 and repeat.body(pc) == a
        assert a[:off] == b[:off] and a[off+4:] == b[off+4:] == b"\xc3"
        for image in (src, repeat):
            assert {k-pc for k in image.fields if pc <= k < pc+len(a)} == {off}
            kind, sym, addr, add = image.fields[pc+off]
            assert (kind, sym, add) == (9, FREE[0], -4)
            assert image.slots[seen[FREE[1]]] == addr
        assert arc.destination(a, pc, off) == seen[FREE[1]]
        assert arc.destination(b, va, off) == FREE[1]
        print("control", hex(va), hex(pc), len(b), "equal outside", off, "free via", hex(FREE[1]))
    jump = seen[WRITER[1]]
    j = src.body(jump)
    assert len(j) == 5 and j[0] == 0xe9
    writer = arc.destination(j, jump, 1)
    assert "DailyLiner" in src.functions[writer][0]
    print("writer wrapper", j.hex(), "to", hex(writer), "source/target",
          len(src.body(writer)), len(target.body(WRITER[1])))


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use check.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    assert arc.digest(target.data) == arc.SHA
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__,
          "capstone", arc.capstone.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    callback = target.body(VA)[0xc2:0xd0]
    assert callback.hex() == "488b7b784885ff7405488b07ff10"
    print("callback", hex(VA+0xc2), callback.hex())
    arc.OUT = Path("work/re001-notify-owner")
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    src, repeat, control = map(arc.Build, ("first", "repeat", "control"))
    size = len(control.body(control.locate("main..Root")))
    print("plain optional DailyLiner", size)
    assert size == 475
    seen = {}
    a, rec = arc.compare(src, repeat, target, VA, seen)
    assert len(rec["callers"]) == 4 and len(set(seen.values())) == len(seen)
    controls(src, repeat, target, seen)
    binary, ev = HERE / "body.bin", HERE / "windows.json"
    result = dict(target_sha256=arc.SHA, windows=[rec])
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: a}
    row = dict(id="node115-foundation-notify-owner-5a8e8a0",
               label="out_recver shared callback and four tables, layout witness",
               component="foundation", dependency="rust-alloc", target="node115",
               start=VA, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=arc.digest(a)),
               source_kind="rustc 1.95.0 ThinLTO drop glue with HashMap and DailyLiner layout witness",
               boundary_basis="Complete .text FDE with four incoming GOT references and matching CFI and LSDA",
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
    print("one rust-alloc FDE", len(a), "raw", rec["raw_equal_bytes"], "outside", rec["unmasked_equal_bytes"])


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
