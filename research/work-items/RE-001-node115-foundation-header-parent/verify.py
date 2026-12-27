"""RE-001 #3906. Rebuild the distinct Parent drop reached from the tree."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE.with_name("RE-001-node115-foundation-header-index")))
import verify as index

arc = index.arc
PARENT, QC = 0x51c4200, 0x51b2160
ITER = ("10dying_next", 0x51dda90, None)
TIMEOUT = ("lib..TimeoutSignature", 0x524e570, None)
RING = ("lib..TimeoutSignature", 0x51b8810, None)
index.FIELDS.update({
    PARENT: {217: arc.FREE, 263: ITER, 327: ITER, 353: TIMEOUT, 376: arc.FREE,
             442: arc.FREE, 473: RING, 497: ("lib..Qc", QC, None), 505: arc.RESUME,
             511: arc.PANIC, 517: arc.PANIC},
    QC: {98: arc.FREE, 151: ITER},
})


def locate(img):
    pc, = [p for p, (name, _) in img.functions.items() if "drop_in_place$LT$lib..Parent$GT$" in name]
    return pc


EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 pyelftools 0.33', 'rustc 1.95.0 (59807616e 2026-04-14)', 'caller 0x5251545 e8b62cf7ff 0x51c4200', 'caller 0x51bf7a7 e8544a0000 0x51c4200', 'Parent without/with retained timeout tree drop and repeat [488, 521, 521]', '0x51c4200 0x51c4409 0x28580 _ZN4core3ptr32drop_in_place$LT$lib..Parent$GT$17he7617ed5b92d9edbE 3183900203298af1121e9af2be888355981c4aa056a4b02472b6de1f9004e98a', 'FDE 0x132cd14 CFI target/source 420e10420e18420e20420e28410e30440e900183068c058d048e038f0203a2010e30410e28420e20420e18420e10420e08460e9001440e30410e28420e20420e18420e10420e08410e9001 420e10420e18420e20420e28410e30440e900183068c058d048e038f0203a2010e30410e28420e20420e18420e10420e08460e9001440e30410e28420e20420e18420e10420e08410e9001 LSDA ff9b29012200c0020000c0020bd10300e00205cc0300d80305830401e6030ffd0301f5031400007f00000000', 'field 217 9 -4 _rjem_sdallocx 0xb9e58 0x64df4a0 0x635de30', 'field 263 4 2556 _ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next17hac348d62ff5d51eaE 0x28790 0x51dda90 -', 'field 327 4 2556 _ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next17hac348d62ff5d51eaE 0x28790 0x51dda90 -', 'field 353 4 988 _ZN4core3ptr117drop_in_place$LT$alloc..collections..btree..map..BTreeMap$LT$$u5b$u8$u3b$$u20$20$u5d$$C$lib..TimeoutSignature$GT$$GT$17hf597f36c1c831dd3E 0x28170 0x524e570 -', 'field 376 9 -4 _rjem_sdallocx 0xb9e58 0x64df4a0 0x635de30', 'field 442 9 -4 _rjem_sdallocx 0xb9e58 0x64df4a0 0x635de30', 'field 473 4 940 _ZN4core3ptr104drop_in_place$LT$node115_base..l1_map..L1Map$LT$$u5b$u8$u3b$$u20$20$u5d$$C$lib..TimeoutSignature$GT$$GT$17h871bf7709a0adc2fE 0x28140 0x51b8810 -', 'field 497 4 1852 _ZN4core3ptr28drop_in_place$LT$lib..Qc$GT$17hede8e0cc8e63bb99E 0x284d0 0x51b2160 -', 'field 505 4 -4 _Unwind_Resume 0xb15d0 0x63f0a50 -', 'field 511 9 -4 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup 0xb9e78 0x64df4c0 0x1680cab', 'field 517 9 -4 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup 0xb9e78 0x64df4c0 0x1680cab', 'raw 483 of 521 outside 477 flips rejected 521', '0x51b2160 0x51b220b 0x284d0 _ZN4core3ptr28drop_in_place$LT$lib..Qc$GT$17hede8e0cc8e63bb99E 2837e550f0e0a3bb656b790180e05bd707c96c282a35d008c197341b31eda91a', 'FDE 0xf5d2fc CFI target/source 4d0e10410e18440e800183038e027e0e08c3ce560e800183038e0202410e18410e10420e08c3ce 4d0e10410e18440e800183038e027e0e08c3ce560e800183038e0202410e18410e10420e08c3ce LSDA ', 'field 98 9 -4 _rjem_sdallocx 0xb9e58 0x64df4a0 0x635de30', 'field 151 4 2556 _ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next17hac348d62ff5d51eaE 0x28790 0x51dda90 -', 'raw 164 of 171 outside 163 flips rejected 171', 'helper 0x51b8810 39 fields [16, 34] outside differences 0 []', 'helper 0x524e570 849 fields [51, 694, 785, 828, 835, 841] outside differences 14 [67, 68, 69, 70, 72, 73, 74, 500, 501, 502]', 'helper 0x51dda90 938 fields [394, 454, 856, 904, 911, 917, 926, 932] outside differences 766 [23, 24, 51, 52, 53, 57, 60, 62, 63, 64]', 'already registered 0x51b2160 node115-w20-unattributed-b-51b2160', 'already registered 0x51b8810 node115-fde-twin-51b8810', 'already registered 0x524e570 node115-rsc-524e570', 'already registered 0x51dda90 node115-w20-sysroot-mono-51dda90', 'one rust-core FDE 521 raw 483 outside 477']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use verify.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    assert arc.digest(target.data) == arc.SHA
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    for caller, off in [(index.TREE, 102), (index.GUARD, 56)]:
        body = target.body(caller)
        assert body[off-1] == 0xe8 and arc.destination(body, caller, off) == PARENT
        print("caller", hex(caller+off-1), body[off-1:off+4].hex(), hex(PARENT))
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    arc.OUT = Path("work/re001-header-parent")
    src, repeat, plain = map(arc.Build, ("first", "repeat", "plain"))
    sizes = [len(img.body(locate(img))) for img in (plain, src, repeat)]
    print("Parent without/with retained timeout tree drop and repeat", sizes)
    assert sizes == [488, 521, 521] and locate(src) == locate(repeat)
    seen = {PARENT: locate(src)}
    a, rec = index.scan(src, target, PARENT, seen)
    _, control = index.scan(src, target, QC, seen)
    assert len(set(seen.values())) == len(seen)
    for r in (rec, control):
        pc = seen[r["start"]]
        assert src.body(pc) == repeat.body(pc)
        assert index.metadata(src, pc) == index.metadata(repeat, pc)
        assert all(src.fields[pc+f["offset"]] == repeat.fields[pc+f["offset"]] for f in r["relocations"])
    for _, va, _ in (RING, TIMEOUT, ITER):
        pc = seen[va]
        x, y = src.body(pc), target.body(va)
        assert len(x) == len(y) and x == repeat.body(pc)
        fields = [addr-pc for addr in src.fields if pc <= addr < pc+len(x)]
        mask = {off+i for off in fields for i in range(4)}
        diffs = [i for i in range(len(x)) if x[i] != y[i] and i not in mask]
        print("helper", hex(va), len(x), "fields", fields, "outside differences", len(diffs), diffs[:10])
        assert (not diffs) == (va == RING[1])
        if va == RING[1]:
            assert fields == [16, 34] and x[15] == 0xe9
            for s, start, tree, free in [(x, pc, seen[TIMEOUT[1]], seen[arc.FREE[1]]),
                                         (y, va, TIMEOUT[1], arc.FREE[1])]:
                assert arc.destination(s, start, 16) == tree and arc.destination(s, start, 34) == free

    binary, ev = HERE / "body.bin", HERE / "windows.json"
    result = dict(target_sha256=arc.SHA, windows=[rec], qc_control=control)
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: a}
    row = dict(id="node115-foundation-header-parent-51c4200",
               label="L1Map header parent cleanup from tree iterator, layout witness",
               component="foundation", dependency="rust-core", target="node115",
               start=PARENT, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=arc.digest(a)),
               source_kind="rustc 1.95.0 drop glue with inferred signature map layout",
               boundary_basis="Complete .text FDE with two incoming direct calls and CFI check",
               evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", 0, "relocations"]))
    registry = arc.load()
    valid = [w for w in registry["windows"] if w["target"] == "node115"]
    for dest in (QC, RING[1], TIMEOUT[1], ITER[1]):
        w, = [w for w in valid if w["start"] == dest]
        assert w["target_body_sha256"] == arc.digest(target.body(dest))
        print("already registered", hex(dest), w["id"])
    overlaps = [w for w in valid if w["start"] < row["end"] and w["end"] > PARENT]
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
    main()
