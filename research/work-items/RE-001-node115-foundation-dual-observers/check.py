"""RE-001 #3906, last-reference paths shared by out_recver and node_ip_updater."""
import json
import subprocess
from pathlib import Path
import sys

sys.path.insert(0, "research/work-items/RE-001-node115-foundation-lock-finalizers")
import compare as arc

ITER = ("IntoIter", 0x5251260, None)
SLICE = ("main..Subscriber", 0x57d8c40, None)
SET_NEXT = ("10dying_next", 0x51dc470, None)
MAP_NEXT = ("10dying_next", 0x51ded00, None)
SET = ("BTreeMap", 0x5242510, None)
OTHER = ("BTreeMap", 0x5247710, None)
STATE = ("main..State", 0x5a5b1e0, None)
WRITER = ("DailyLiner", 0x5a4d200, None)
FREE, LOCK, TAIL, PANIC = arc.FREE, arc.LOCK, arc.TAIL, arc.PANIC
CASES = {
    0x5a8c530: (0x5a8c863, "main..Subs$GT$", 0x5a4e800, 0x64e72c0, "sender map and set", {
        192: ITER, 224: SLICE, 235: SLICE, 270: FREE, 391: SET_NEXT, 420: FREE,
        433: LOCK, 445: TAIL, 457: TAIL, 533: FREE, 542: WRITER, 582: FREE,
        621: SLICE, 656: FREE, 664: PANIC, 679: SET, 687: PANIC, 726: FREE,
        739: LOCK, 751: TAIL, 763: TAIL, 772: STATE, 801: FREE, 809: arc.RESUME, 815: PANIC,
    }),
    0x5a8ca60: (0x5a8cdaf, "main..Routes", 0x5a4e800, 0x64e6f20, "24-byte ring and three trees", {
        133: FREE, 183: MAP_NEXT, 311: SET_NEXT, 439: SET_NEXT, 459: OTHER,
        480: FREE, 493: LOCK, 505: TAIL, 517: TAIL, 593: FREE, 602: WRITER,
        640: FREE, 693: SET, 715: SET, 727: OTHER, 748: FREE, 761: LOCK,
        773: TAIL, 785: TAIL, 794: STATE, 823: FREE, 831: arc.RESUME, 837: PANIC, 843: PANIC,
    }),
}


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 | Which two last-reference paths do both launchers share?', '', 'Foundation, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference main c7571fdad16640f50c6e88390b66b28d0e509279 plus the sibling', 'subscriber-drops sender model. Two rust-alloc dependency windows, no gate', 'request. Only static reads and offline compilation were used.', '', '## Reproduce', '', 'Run from the repository root on Linux x86-64 with rustc and Cargo 1.95.0,', 'Capstone 5.0.7, pyelftools 0.33 and the vendored dependency prerequisites.', '', '```sh', 'd=research/work-items/RE-001-node115-foundation-dual-observers', '(cd "$d" && sha256sum -c MANIFEST.sha256)', 'python3 "$d/check.py" >work/dual-observers.log', 'cmp "$d/offline.log" work/dual-observers.log', 'objdump -d -Mintel --start-address=0x5a8c530 --stop-address=0x5a8c863 artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x5a8ca60 --stop-address=0x5a8cdaf artifacts/node/115/hl-node', 'make verify catalogue-check', '```', '', 'Initial registration uses `python3 "$d/check.py" --register` and', '`make catalogue`. [build.sh](build.sh) gives the full options, including two', 'codegen units for main, ThinLTO and cold callsite threshold 75. The locked', 'node115-base and RE-008 sender builds supply dependencies. Both probe builds', 'recompile main and both support crates, sharing Cargo outputs. No executable', 'is run. The original project graph and compiler flags are unknown.', '', '## Evidence', '', 'All addresses are ELF VAs. The [out_recver capture](../RE-001-node115-foundation-launch-drops/)', 'drop at 0x5a4e800 releases the pointer at +0xb0 via 0x64e72c0 and +0xc0', 'via 0x64e6f20 after a last strong decrement. The [node_ip_updater drop](../RE-001-node115-foundation-ip-drop/)', 'at 0x5a3be70 uses both slots too. [offline.log](offline.log) records all', '11 call instructions across those two FDEs and the RELATIVE resolutions.', '', '| Slot | Complete .text interval | FDE | LSDA | Raw equal | Outside fields |', '|---|---|---|---|---|---|', '| 0x64e72c0 | [0x5a8c530, 0x5a8c863) | 0x13aae90 | 0x3eb040 | 744/819 | 719/719 |', '| 0x64e6f20 | [0x5a8ca60, 0x5a8cdaf) | 0x13aaf9c | 0x3eb0dc | 770/847 | 751/751 |', '', 'Both load the allocation through the first argument and distinguish the', 'high-bit-only capacity at allocation +0x6c0. The first calls 0x5251260', 'for the tree or 0x57d8c40 on both runs of the wrapped 40-byte rows.', 'The second frees a 24-byte-stride ring or loops through 0x51ded00. Both', 'drain a tree at +0x6e0 via 0x51dc470. Only the second repeats that loop at', '+0x6f8 and calls 0x5247710 on +0x710. Last weak release frees 0x700 and', '0x730 bytes respectively.', '', 'Both also free the buffer at +0x20/+0x28, call 0x15516f0 on +0x140 and', '0x5a39fb0 twice at +0x168 and +0x410. The value 1,000,000,000 at +0x138', 'skips the hash allocation and +0x40 writer drop. The other path computes', '49 times the bucket mask plus 65 for a nonempty allocation. Cleanup can', 'instead call 0x5a5b1e0 with +0x38.', '', '## Interpretation and controls', '', '[main.rs](main.rs) combines the repository L1Map, Tokio sender, lock', 'registration and two observer tails with a 264-byte optional record. Its', 'Duration supplies the invalid nanosecond niche. Its 176-byte DailyLiner', 'fits immediately before the 48-byte-bucket map. The observer model adapts', 'lock-observers and the optional record builds on the A97 finding in', 'foundation-drop-layouts. Rust field ordering and the explicit size checks', 'make this a layout witness. The field names, key types, contents of the', 'plain words and actual lock implementation remain inferred.', '', 'The typed Arc drop shims select distinct compiled functions. The sibling', 'lock-finalizers comparator verifies both linked copies, full FDE lengths,', 'CFI, LSDA, every source .rela.text field and the direct or GOT destinations.', '[windows.json](windows.json) lists 25 and 24 four-byte PLT32/GOTPCREL', 'fields, including section-relative addends. [bodies.bin](bodies.bin)', 'retains the unmodified linked bodies. Both qualify only after relocation,', 'zero raw-identical or unmatched among these two. Every one-byte low-bit', 'flip, truncation and extension fails. Adding one word after the writer keeps', 'both lengths but changes 27 and 29 unmasked bytes, respectively.', '', 'The helper diagnostics give no additional credit. Even at equal extent', 'the lock differs at +409 decimal, and both dying_next instances and', '0x5247710 differ. The sender iterator, slice, observer, writer and allocator', 'differ in length in this build. Agreement outside helper fields alone leaves', 'their downstream references open. Vtables, other data, CIE/personality,', 'link layout, behavior and whole-ELF identity remain open. Next reconstruct', 'the surrounding capture drop at 0x5a4e800, including its constant writes.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['a2b98179022a9d9ad04a5670e8d749902cda4aa1bfdd9de473963617a93d5e23  README.md', '4aba0d1a93dd8f7179b080b2f2989a1658777a4f61b97464a691ca89f5df1a43  bodies.bin', 'aa17908851fc17f6564ff8278a4fbfe838711ac3c2e9dd810a5cc23011e306a3  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '3fef792ee04f2ae378cefb4e597b7a7c119a6e955b676a4943372839c004abff  main.rs', '7e253ceed5f9760c6273f721947d15491f15039f73f93443260504a6a8959be3  offline.log', '181fc70f2a5d54a9a74b7c2dd30a65f31c3c96e235e5ff1a7a73e412902f4157  windows.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def diagnostics(source, control, target, va, rec):
    _, tag, _, slot, _, fields = CASES[va]
    assert len(arc.edges(target, 0x5a3be70, slot, va)) == (3 if va == 0x5a8c530 else 5)
    pc = control.locate(tag)
    a, b = control.body(pc), target.body(va)
    assert {k-pc for k in control.fields if pc <= k < pc+len(a)} == set(fields)
    mask = {i+j for i in fields for j in range(4)}
    diff = [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if i not in mask and x != y]
    print("extra writer word", len(a), "differences outside fields", diff)
    assert diff and diff[0] == (17 if va == 0x5a8c530 else 15)
    for row in {r["target_function"]: r for r in rec["bindings"]}.values():
        if row["source_target_lengths"] is None:
            continue
        left, right = row["source_function"], row["target_function"]
        a, b = source.body(left), target.body(right)
        if len(a) == len(b):
            mask = {i-left+j for i in source.fields if left <= i < left+len(a) for j in range(4)}
            diff = [i for i, (x, y) in enumerate(zip(a, b)) if i not in mask and x != y]
            print("helper diagnostic only", hex(right), "same extent", len(a), "outside-field differences", len(diff), "first", diff[:8])


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Run check.py [--register] with assertions enabled")
    print("RE-001 #3906 node #115", arc.SHA, "capstone", arc.capstone.__version__, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    target = arc.Image(arc.prior.target_data())
    assert arc.digest(target.data) == arc.SHA
    subprocess.run(["bash", str(arc.HERE / "build.sh")], check=True)
    src, repeat, control = map(arc.Build, ("first", "repeat", "control"))
    seen, records, rows, bodies = {}, [], [], bytearray()
    binary, ev = arc.HERE / "bodies.bin", arc.HERE / "windows.json"
    for va in CASES:
        a, rec = arc.compare(src, repeat, target, va, seen)
        pc = src.locate(CASES[va][1])
        assert src.functions[pc] == repeat.functions[pc]
        assert target.frames[va]["end"] == rec["end"]
        assert {k-pc for k in repeat.fields if pc <= k < pc+len(a)} == set(CASES[va][-1])
        diagnostics(src, control, target, va, rec)
        rows.append(dict(id=f"node115-foundation-dual-observers-{va:x}",
                         label=f"Arc::drop_slow layout witness, {CASES[va][4]}",
                         component="foundation", dependency="rust-alloc", target="node115",
                         start=va, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
                         source=dict(path=str(binary), encoding="binary", offset=len(bodies),
                                     body_sha256=arc.digest(a)),
                         source_kind="rustc 1.95.0 ThinLTO Arc finalizer, inferred payload layout",
                         boundary_basis="Complete .text FDE, caller GOT and LSDA checked",
                         evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", len(records), "relocations"])))
        records.append(rec)
        bodies.extend(a)
    assert len(set(seen.values())) == len(seen)
    assert all(len(w["bindings"]) == len(w["relocations"]) for w in records)
    result = dict(target_sha256=arc.SHA, windows=records)
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: bytes(bodies)}
    pins = {str(path): arc.digest(data) for path, data in files.items()}
    registry = arc.load()
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and any(w["start"] < r["end"] and w["end"] > r["start"] for r in rows)]
    if "--register" in sys.argv:
        assert all(any(all(w[k] == r[k] for k in ("id", "component", "start", "end",
                                                    "target_body_sha256", "evidence"))
                       for r in rows) for w in overlaps), [w["id"] for w in overlaps]
        for path, data in files.items():
            path.write_bytes(data)
        arc.upsert_windows(rows, shard=arc.SHARD, evidence=pins)
    else:
        assert sorted(overlaps, key=lambda w: w["start"]) == rows
        assert all(path.read_bytes() == data for path, data in files.items())
        assert all(registry["evidence_sha256"][key] == val for key, val in pins.items())
    print("verified", len(rows), "rust-alloc FDEs", len(bodies), "bytes",
          sum(r["raw_equal_bytes"] for r in records), "raw",
          sum(r["unmasked_equal_bytes"] for r in records), "outside")


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    here = Path(__file__).resolve().parent.relative_to(Path.cwd())
    arc.HERE, arc.OUT, arc.CASES = here, Path("work/re001-dual-observers"), CASES
    main()
