"""RE-001 #3906. Node #115 collection arms of two 20-byte-key map inserts."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-header-index")
import verify as index

arc = index.arc
arc.OUT = Path("work/re001-map-transitions")
DEMOTE, PROMOTE, SENDERS = 0x5ba6080, 0x515e5f0, 0x5156af0
CASES = {
    DEMOTE: (0x4dd8960, 0x4dd8a28, 769, "SpecFromIter", "Vec from tree, 36-byte value"),
    PROMOTE: (0x4dd8960, 0x4dd8b4a, 399, "BTreeMap", "tree from deque, 36-byte value"),
    SENDERS: (0x4dd6a10, 0x4dd6bdc, 472, "BTreeMap", "tree from deque, sender and eight bytes"),
}
NEXT = ("10dying_next", 0x51e3660, None)
MALLOC = ("_rjem_malloc", 0x64df480, 0x6355830)
ERROR = ("handle_alloc_error", 0x64df490, 0x141e251)
DROP = ("drop_in_place", 0x51b6560, None)
index.FIELDS.update({
    DEMOTE: {47: ("handle_error", 0x64df498, 0x141e264), 69: MALLOC,
             295: NEXT, 503: NEXT, 575: ("do_reserve_and_handle", 0x5963a10, None),
             617: NEXT, 633: arc.PANIC, 663: NEXT, 682: arc.PANIC, 712: arc.FREE,
             720: arc.RESUME, 743: NEXT, 759: arc.RESUME, 765: arc.PANIC},
    PROMOTE: {45: ("SpecFromIter", 0x5b831a0, None), 100: MALLOC,
              203: ("bulk_push", 0x4ce1b10, None), 264: arc.FREE,
              309: ("insertion_sort_shift_left", 0x53e72b0, None), 330: ERROR,
              349: ("driftsort_main", 0x64e53a8, 0x4f39580),
              387: arc.FREE, 395: arc.RESUME},
    SENDERS: {45: ("SpecFromIter", 0x5b971b0, None), 110: MALLOC,
              225: ("bulk_push", 0x4cc44d0, None), 269: ("4drop", 0x5b4ca90, None),
              300: arc.FREE, 339: ("insertion_sort_shift_left", 0x53f07c0, None),
              360: ERROR, 373: ("driftsort_main", 0x64eba80, 0x4f3c700),
              391: DROP, 399: arc.PANIC, 433: arc.FREE, 441: arc.RESUME,
              454: DROP, 462: arc.RESUME, 468: arc.PANIC},
})


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 | Collection calls in two L1Map inserts', '', 'Foundation, Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference 9f757598e451611aa7126ef988a698cb2985461c. MIT probe.', 'Three rust-alloc comparisons, no first-party credit or gate change.', '', '## Observations', '', 'These are complete half-open .text FDEs at ELF virtual addresses. The', '[log](offline.log) records the instructions leading into each call,', 'object identities, unwind bytes, destinations and helper comparisons.', '[windows.json](windows.json) binds each displacement to the compiled', 'symbol and target referent. [bodies.bin](bodies.bin) contains the three', 'linked Rust functions in table order.', '', '| Caller FDE and call site | Callee | Raw equal | Equal outside RELA fields |', '| --- | --- | ---: | ---: |', '| 0x4dd8960 at 0x4dd8a28 | [0x5ba6080, 0x5ba6381) | 721/769 | 713/713 |', '| 0x4dd8960 at 0x4dd8b4a | [0x515e5f0, 0x515e77f) | 365/399 | 363/363 |', '| 0x4dd6a10 at 0x4dd6bdc | [0x5156af0, 0x5156cc8) | 416/472 | 412/412 |', '', 'The callers index the ring through the same', '[mutable access](../RE-001-node115-loc-edge-4dd8e5d/) in', '[base/src/l1_map/entry.rs](../RE-001-node115-loc-edge-4dd6f27/).', 'At 0x5ba61c4 the tree iterator indexes 20-byte keys at +8. At 0x5ba61e0', 'the value stride is 36 and the value base is +0xe4. The byte loaded', 'from +0xf0 at 0x5ba61fb is compared with 2 at 0x5ba621d. The output', 'cursor advances by 56 at 0x5ba6252. A bool at value offset 12 supplies', 'this end-of-iteration niche in the Rust witness.', '', 'Both tree constructors first collect the deque into a vector. Empty', 'input skips allocation, one row skips sorting, and the sort choice', 'changes at 21 rows (0x515e70e, 0x5156c32). The leaf allocations at', '0x515e64d and 0x5156b57 request 632 and 408 bytes. The latter constructor', 'calls 0x5b4ca90 at 0x5156bfc. Its caller also uses 0x5b6ebc0, linking', 'both directions to the [subscriber layout](../RE-001-node115-foundation-subscriber-retain/).', 'This motivates the separate 16-byte sender and tail witness.', '', '## Reproduction', '', 'From the repository root on Linux x86-64 with rustc 1.95.0, Python,', 'pyelftools and Capstone as recorded in the log. All builds and checks', 'are offline. No probe or captured binary is run.', '', '```sh', 'p=research/work-items/RE-001-node115-foundation-map-transitions', 'bash "$p/build.sh"', 'python3 -B "$p/check.py" >work/re001-map-transitions/replay.log', 'cmp "$p/offline.log" work/re001-map-transitions/replay.log', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for bounds in 5ba6080:5ba6381 515e5f0:515e77f 5156af0:5156cc8 4dd8960:4dd8eb1 4dd6a10:4dd7004', 'do', '    objdump -d -Mintel --start-address=0x"${bounds%:*}" --stop-address=0x"${bounds#*:}" artifacts/node/115/hl-node', 'done', '```', '', '[build.sh](build.sh) uses the [locked dependencies](../RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.lock)', 'and [sender definition](../RE-001-node115-foundation-subscriber-drops/up.rs).', 'Following the [upstream sort experiment](../RE-008-node115-lifecycle-btreemap-from-vecdeque/),', '[rows.rs](rows.rs) instantiates both collections in an rlib. This gives', '[main.rs](main.rs) direct calls for insertion sort and indirect calls to', 'driftsort_main via 0x64e53a8 and 0x64eba80. Compiling rows as a local', 'module instead produces direct PLT32 calls to driftsort_main and lengths', '398 and 471. Those two controls fail the extent test.', '', 'Two ThinLTO builds give identical linked files. All 1,488 bytes outside', '38 four-byte PLT32 or GOTPCREL operands agree, with 1,502 of 1,640 equal', 'raw. The [shared scanner](../RE-001-node115-foundation-header-index/verify.py)', 'checks every operand, GOT addend or PLT import, and rejects truncation,', 'extension and a low-bit flip at each of the 1,640 positions, including', 'the fields. LSDA bytes agree, as do the FDE instructions after removing', 'trailing zero padding. Absolute unwind placement, CIE and personality', 'identity remain open.', '', '## Limitations', '', 'The row layouts, upstream compilation boundary and domain names are', 'inferences. Neither enclosing insert is registered here. The helper', 'comparison logs lengths and differences outside source relocations', 'without giving those callees credit. In particular 0x51e3660 differs', 'at 770 unmasked positions, 0x4cc44d0 is 1,482 bytes against 2,126,', 'and both allocator bodies differ in length. Transitive relocation,', 'data, vtable, unwind and whole-ELF closure remain open. Next isolate', 'the sender destruction path inside bulk_push at 0x4cc44d0 with the', 'owning lane, and the key copy at the small-map miss in 0x4dd8960.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['7233f70bf589a317667956e6025253678a8cab14848a85a9b68619196e213c48  README.md', 'e3a4f89fbec28169db23804151f5ee557eb3d706069aaade3e250618363929d4  bodies.bin', '664907d168bbeaa2b894e83fc8ab3969b9c62355e7089382e195e7e657686709  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'aff52eb6628b1a1d3c42a918c2112ba650b42ac6731940bb30a87e83b813abe2  main.rs', '94938bd56d44792537eecc3c5d7250bbd874cd233637bdb62c0fc7c81f101f58  offline.log', 'c09aaf2101bdf1ae32526e2f69cc464097a14c1b16c34949a64d83612d0ee8c8  rows.rs', '107375035a1f7d4a57629ae7e251f266f7b5949db28a97c289b9496e9814f134  windows.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def locate(src, kind, length):
    pc, = [a for a, (name, n) in src.functions.items()
           if n == length and "9from_iter" in name and kind in name]
    return pc


def helpers(src, target, seen):
    for dest, addr in sorted(seen.items()):
        if dest in CASES or dest == arc.RESUME[1]:
            continue
        if dest in target.slots:
            addr, dest = src.slots[addr], target.slots[dest]
        a, b = src.body(addr), target.body(dest)
        print("callee", hex(dest), len(a), len(b), arc.digest(a), arc.digest(b))
        if len(a) == len(b):
            offsets = sorted(k-addr for k in src.fields if addr <= k < addr+len(a))
            mask = {o+i for o in offsets for i in range(4)}
            diffs = [i for i in range(len(a)) if i not in mask and a[i] != b[i]]
            print("  fields", offsets, "outside differences", len(diffs), diffs[:6])


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("check.py [--register] requires assertions")
    target = arc.Image(arc.prior.target_data())
    assert arc.digest(target.data) == arc.SHA
    print("node115", arc.SHA, "pyelftools", arc.elftools.__version__, "capstone", arc.capstone.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    src, repeat, control = map(arc.Build, ("first", "repeat", "control"))
    assert src.data == repeat.data
    print("two equal builds", arc.digest(src.data), "control", arc.digest(control.data))
    seen = {}
    binary, ev = HERE / "bodies.bin", HERE / "windows.json"
    records, bodies, rows = [], bytearray(), []
    md = arc.capstone.Cs(arc.capstone.CS_ARCH_X86, arc.capstone.CS_MODE_64)
    for va, (parent, call, size, kind, label) in CASES.items():
        ins = list(md.disasm(target.body(parent)[:call-parent+5], parent))[-1]
        assert ins.address == call and ins.bytes[0] == 0xe8
        assert arc.destination(ins.bytes, call, 1) == va
        print("caller", hex(parent), hex(call), target.read(call-20, 25).hex())
        pc = seen[va] = locate(src, kind, size)
        if va != DEMOTE:
            old = locate(control, kind, size-1)
            shift = 348 if va == PROMOTE else 372
            rel, symbol, _, add = control.fields[old+shift]
            assert (rel, add) == (4, -4) and "driftsort_main" in symbol
            assert control.body(old)[shift-1] == 0xe8
            print("local sort control", size-1, shift, symbol, arc.digest(control.body(old)))
        a, rec = index.scan(src, target, va, seen)
        rec.update(caller=parent, call=call, symbol=src.functions[pc][0])
        rows.append(dict(id=f"node115-foundation-map-transitions-{va:x}",
                         label=label + ", 20-byte key layout witness",
                         component="foundation", dependency="rust-alloc", target="node115",
                         start=va, end=va+size, target_body_sha256=rec["target_body_sha256"],
                         source=dict(path=str(binary), encoding="binary", offset=len(bodies),
                                     body_sha256=arc.digest(a)),
                         source_kind="rustc 1.95.0 ThinLTO alloc collection with layout witnesses",
                         boundary_basis="Complete .text FDE, decoded insert caller, CFI and LSDA",
                         evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", len(rows), "relocations"])))
        bodies.extend(a)
        records.append(rec)
    assert len(set(seen.values())) == len(seen)
    helpers(src, target, seen)
    registry = arc.load()
    valid = [w for w in registry["windows"] if w["target"] == "node115"]
    result = dict(target_sha256=arc.SHA, windows=records)
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: bytes(bodies)}
    overlaps = [w for w in valid if any(w["start"] < r["end"] and w["end"] > r["start"] for r in rows)]
    pins = {str(k): arc.digest(v) for k, v in files.items()}
    if "--register" in sys.argv:
        assert all(w in rows for w in overlaps), [w["id"] for w in overlaps]
        for path, data in files.items():
            path.write_bytes(data)
        arc.upsert_windows(rows, shard=arc.SHARD, evidence=pins)
    else:
        assert sorted(overlaps, key=lambda w: w["id"]) == sorted(rows, key=lambda w: w["id"])
        assert all(path.read_bytes() == data for path, data in files.items())
        assert all(registry["evidence_sha256"][k] == v for k, v in pins.items())
    print("three FDEs", len(bodies), "raw", sum(r["raw_equal_bytes"] for r in records),
          "outside", sum(r["unmasked_equal_bytes"] for r in records))


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
