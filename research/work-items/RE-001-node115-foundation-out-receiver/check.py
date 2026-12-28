"""RE-001 #3906. Verify the out_recver receiver and counter teardown."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-header-index")
import verify as index

arc = index.arc
VA = 0x5a572a0
NOTIFY = ("NotifyGuard14notify_waiters", 0x64e01e8, 0x5ce57c0)
POP = ("3pop17", 0x5819d10, None)
MSG = ("up..Message", 0x5a4cfe0, None)
CHANNEL = ("9drop_slow", 0x64e72e0, 0x5a8cf40)
COUNT = ("9drop_slow", 0x64e6eb0, 0x5a8c0f0)
ABORT = ("process5abort", 0x64e02e8, 0x5c9b050)
LOCK = ("RawMutex9lock_slow", 0x64e01f8, 0x5bb59d0)
GUARD = ("5drain", 0x5a472b0, None)
index.FIELDS[VA] = {
    109: NOTIFY, 250: POP, 284: MSG, 314: POP, 344: MSG, 366: CHANNEL,
    406: COUNT, 430: ABORT, 444: LOCK, 476: GUARD, 493: CHANNEL,
    521: COUNT, 529: arc.RESUME, 535: arc.PANIC, 541: arc.PANIC,
}


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 | Teardown of the out_recver capture at offset zero', '', 'Foundation dependency, Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Static comparison in `artifacts/node/115/hl-node`, ELF VAs, reference', 'tree e63905d80d with the sibling foundation header-index comparator.', 'New code MIT. One dependency window. No gate change.', '', '## Observations', '', 'The [launch teardown](../RE-001-node115-foundation-launch-drops/) tests', 'the byte at +0x220. State 3 calls 0x5a572a0 at 0x5a5cd2a, state 0 at', '0x5a5cd40. Both pass the capture base. This resolves one of the two', 'opaque fields on those paths. The complete .text FDE is', '[0x5a572a0, 0x5a574c1).', '', 'The first pointer supplies the flag at +0x1b8, the word at +0x1c0', 'whose low bit is set and the waiter structure at +0x188. After the', 'notify call, bit 1 is set in the word at +0x110 by compare-exchange.', 'A prior zero can lead to an indirect call through +0x18.', 'Both drain loops call 0x5819d10 with +0x1a0 and +0x80. For a first', 'word at most 0x8000000000000007 unsigned they atomically subtract', 'two at +0x1c0, branching to abort on borrow. They recheck the tag', 'before calling 0x5a4cfe0. An exceptional path passes a stack guard', 'to 0x5a472b0. Normal and exceptional paths release the first pointer', 'and the distinct Arc at capture +8, through slots 0x64e72e0 and', '0x64e6eb0 respectively.', '', '## Reproduce', '', 'Use Linux x86-64, Rust/Cargo 1.95.0, Python 3, pyelftools 0.33,', 'binutils and Bash from repository root. Only the initial fetch may', 'need network access. No built or captured program runs.', '', '```sh', 'cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.toml', 'd=research/work-items/RE-001-node115-foundation-out-receiver', 'python3 "$d/check.py"', '(cd "$d" && sha256sum -c MANIFEST.sha256)', 'objdump -d -Mintel --start-address=0x5a572a0 --stop-address=0x5a574c1 artifacts/node/115/hl-node', '```', '', '[Build](build.sh) checks the sender probe manifest and pins vendored', 'Tokio 1.53.1 and the unmodified [RE-008 batch 17 message model](../RE-008-node115-consensus-identity-batch-17/source/messages.rs).', 'The latter supplies the channel users in an upstream crate.', '[main.rs](main.rs) retains the drop of an UnboundedReceiver plus shared', 'atomic counter. This is an inferred layout. Two codegen units, ThinLTO,', 'rotation limit 4, cold threshold 75 and inline threshold 225 yield 560', 'bytes without forced imports. LLVM force-import-all yields 545 bytes', 'twice. LLVM reports failed imports of external declarations while both', 'rustc commands succeed. See [offline.log](offline.log) for counts and', 'examples and work/re001-out-receiver/{first,repeat}/diagnostics.log for', 'all messages. Original compiler options remain unknown.', '', '## Comparison and limits', '', '[Check](check.py) compares two [compiled bodies](body.bin), symbols,', 'relocation records, CFI and LSDA. [Records](windows.json) retain all', '15 four-byte GOTPCREL and PLT32 fields and their destinations, including', 'section-relative addends. The target matches 503/545 bytes raw and', '485/485 outside these fields. One qualified match, zero raw-equal,', 'zero unmatched in this selected set. Every low-bit flip, truncation', 'and extension fails. To register use the check with `--register` then', '`make catalogue`.', '', 'Helper lengths still differ for notify, pop, message, mutex contention', 'and the exceptional drain. In particular the compiled exceptional', 'call targets Guard::drain, 117 bytes against 148 at 0x5a472b0.', 'Matching operand roles do not establish helper identity. No helper', 'is counted here. Waker vtable, payload identity, personality, placement', 'and whole-component identity remain open. Next resolve the +0xa8', 'capture at 0x5a4e800.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['1b10e1740f6a4eb95c2fab866569d6dd9457b30936631e18d7eb0ef6d8158e9d  README.md', '7ffde173224a8e9ab05944055e0f32bca690bc51e5324072e1fff9ba0eaec7b9  build.sh', '1561f9f3d4816ff8d169efae3c7c10ceb8f593156f0cd9749b4adc71d3cfdfbf  main.rs', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '16d16d3982b0ff6fac7521a13221b2bc961e51d5ed440e2b7bb181676240e622  body.bin', 'c520d064ecd7ce1f15ee37dc050847a552f240be87e01a4f4d93c56a346c81af  windows.json', 'a303f37307775651cb36cc2eb8eb54766d8050bb18152328854b517962f06631  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use check.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    assert arc.digest(target.data) == arc.SHA and target.frames[VA]["end"] == 0x5a574c1
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    caller = 0x5a5cd10
    b = target.body(caller)
    for off in (0x1a, 0x30):
        assert b[off] == 0xe8 and arc.destination(b, caller, off+1) == VA
        print("direct", hex(caller+off), b[off:off+5].hex(), hex(VA))
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    arc.OUT = Path("work/re001-out-receiver")
    src, repeat = map(arc.Build, ("first", "repeat"))
    tag = "drop_in_place$LT$main..Receiver$GT$"
    elf = arc.ELFFile(arc.BytesIO((arc.OUT / "plain").read_bytes()))
    size, = [s["st_size"] for s in elf.get_section_by_name(".symtab").iter_symbols() if tag in s.name]
    assert size == 560
    print("without force-import-all", size)
    for mode in ("first", "repeat"):
        diagnostics = (arc.OUT / mode / "diagnostics.log").read_text().splitlines()
        print(mode, "import diagnostics", len(diagnostics), "sample", sorted(set(diagnostics))[:2])
    pc, = [p for p, (s, n) in src.functions.items() if tag in s]
    seen = {VA: pc}
    a, rec = index.scan(src, target, VA, seen)
    assert src.functions[pc] == repeat.functions[pc] and a == repeat.body(pc)
    assert index.metadata(src, pc) == index.metadata(repeat, pc)
    assert all(src.fields[pc+i] == repeat.fields[pc+i] for i in index.FIELDS[VA])
    assert len(set(seen.values())) == len(seen)
    for name, dest, ref in (NOTIFY, POP, MSG, CHANNEL, COUNT, ABORT, LOCK, GUARD, arc.PANIC):
        q = src.slots[seen[dest]] if ref else seen[dest]
        print("helper", name, hex(ref or dest), "source/target", len(src.body(q)), len(target.body(ref or dest)))
    binary, ev = HERE / "body.bin", HERE / "windows.json"
    result = dict(target_sha256=arc.SHA, windows=[rec])
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: a}
    row = dict(id="node115-foundation-out-receiver-5a572a0",
               label="out_recver counted UnboundedReceiver teardown, layout witness",
               component="foundation", dependency="rust-core", target="node115",
               start=VA, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=arc.digest(a)),
               source_kind="rustc 1.95.0 ThinLTO drop glue with Tokio 1.53.1 and batch-17 message model",
               boundary_basis="Complete .text FDE with two incoming calls and matching CFI and LSDA",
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
