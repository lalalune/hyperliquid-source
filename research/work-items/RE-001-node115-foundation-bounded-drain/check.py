"""RE-001 #3906. Two bounded-channel dependency FDEs from the same build."""
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-header-index")
import verify as index

arc = index.arc
arc.OUT = Path("work/re001-bounded-drain")
RX, GUARD = 0x5aab270, 0x5a48320
CLOSE = ("Semaphore5close", 0x5ce56f0, None)
NOTIFY = ("NotifyGuard14notify_waiters", 0x64e01e8, 0x5ce57c0)
SLOW = ("9drop_slow", 0x64e4cb8, 0x5a8e7c0)
POP = ("12pop_for_drop", 0x58193b0, None)
ADD = ("18add_permits_locked", 0x5ce5310, None)
LOCK = ("RawMutex9lock_slow", 0x64e01f8, 0x5bb59d0)
UNLOCK = ("RawMutex11unlock_slow", 0x64e0f38, 0x5bb5650)
index.FIELDS[CLOSE[1]] = {134: LOCK, 154: UNLOCK, 175: arc.RESUME, 186: UNLOCK, 194: arc.PANIC}
ITEM = ("..Pending", 0x5a43180, None)
index.FIELDS[RX] = {
    49: CLOSE, 119: NOTIFY, 257: SLOW, 282: POP, 321: ADD, 354: LOCK, 372: POP,
    426: POP, 465: ADD, 498: LOCK, 514: LOCK, 534: ITEM, 542: arc.RESUME,
    555: ITEM, 570: ("..Guard$LT$$LP$", GUARD, None), 578: arc.RESUME, 584: arc.PANIC,
}
index.FIELDS[GUARD] = {
    35: POP, 77: SLOW, 106: POP, 145: ADD, 177: LOCK, 190: ITEM, 198: arc.RESUME,
}


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 | Bounded receiver cleanup behind the subscriber channel', '', 'Foundation dependency comparisons, Linux x86-64 node #115, ELF VAs in', '`artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference f62b66a1daa20ef7f8ccf9348310fead150a3c91. New evidence MIT.', 'Static analysis only. No gate change.', '', '## Observation', '', 'The caller at 0x5a59630 passes fields +0x38 and +0x60 at 0x5a59673', 'and 0x5a5970f. Both calls go to the first complete .text FDE below.', 'Its cleanup call at +0x239 identifies the second. Both functions use', 'the same queue pop, permit release, contended lock, shared allocation', 'and exceptional item cleanup destinations. The [log](offline.log)', 'records both incoming call encodings, the FDE locations, CFI, LSDA', 'and every linked field. The [records](windows.json) also retain both', 'body digests and all resolved operands.', '', '| Half-open extent | Dependency | Raw equal | Equal outside fields |', '| --- | --- | ---: | ---: |', '| [0x5aab270, 0x5aab4bc) | Tokio Rx drop | 537/588 | 520/520 |', '| [0x5a48320, 0x5a483ea) | rust-core guard drop glue | 180/202 | 174/174 |', '', 'At +0x11 the receiver tests channel byte +0x1b8 and sets it if clear.', 'The semaphore at +0x1c0 is closed even when the byte was already set.', 'After notification, an atomic update at +0x110 can lead to an indirect', 'call at +0xf3 through table offset +0x18. The drain passes channel', '+0x1a0 and +0x80 to 0x58193b0. It stops for either 1000000000 or', '1000000001 in the dword at returned offset 16. For an item it returns', 'one permit at 0x5ce5310 before decrementing the strong count. A zero', "count calls through 0x64e4cb8. The ordinary exit runs the guard's", 'drain too. The exceptional path can call 0x5a43180 on the outstanding', 'item before dropping the guard.', '', '## Model and controls', '', '[Build](build.sh) checks the vendored Tokio 1.53.1 source hash and', 'the RE-008 sender packet, using its locked dependencies. The', '[model](model.py) works on scratch copies. Both variants retain', 'private methods by address, keep semaphore close and Rx drop out of', 'line, and inline drain. With the original drain the two lengths are', '638 and 220. On the normal path it retests the two sentinels after', 'adding a permit. On #115 the count decrement follows directly.', '', 'The adapted [drain](drain.rs) loads the three guard references before', 'the loop. A pop wrapper returns a ManuallyDrop slot. The Pending guard', 'owns cleanup during permit return. After success the slot still holds', 'the same value and the guard is disarmed before dropping the payload.', 'This models the single discriminant decision and preserves exceptional', 'cleanup. It is a build witness, not a claim about original source.', 'The Arc of a byte vector and Instant layout follows the', '[subscriber channel](../RE-001-node115-foundation-subscriber-channel/).', 'The caller is a consensus lead. Both comparisons here are dependency', 'work on the receiver side of the same channel layout, with no first-party', 'credit or repeated credit for queue pop, Arc, or option drop.', '', '## Reproduce', '', 'From repository root on Linux x86-64 with Bash, Python 3, pyelftools', '0.33, Capstone, binutils and Rust/Cargo 1.95.0. Only the locked fetch', 'may need network access. Neither linked executable is run.', '', '```sh', 'cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.toml', 'p=research/work-items/RE-001-node115-foundation-bounded-drain', 'python3 "$p/check.py"', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'objdump -d -Mintel --start-address=0x5aab270 --stop-address=0x5aab4bc artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x5a48320 --stop-address=0x5a483ea artifacts/node/115/hl-node', '```', '', 'The [check](check.py) requires two identical linked images and uses', 'the sibling header-index scanner. Each pair of builds was byte-identical', 'within its checkout. In a second checkout the linked SHA-256 was', '`38b18e54e3c7a038e002d2fa64abb7dca06398610f06c254d44e58dbd47d5299`', 'instead of the hash in offline.log. Comparing ELF section contents with', 'pyelftools showed differences only in .note.gnu.build-id, .debug_info,', '.debug_line, .debug_line_str and the two debug relocation sections.', 'The packet bytes and windows.json reproduced unchanged across checkouts.', 'All 24 fields are four-byte PLT32', 'or GOTPCREL records with addend -4. It checks operands independently,', 'including RELATIVE addends and the unwind PLT. It rejects shortened', 'and extended bodies and a bit flip at every byte including masked fields.', 'Both CFI and LSDA agree exactly. [Compiled bytes](bodies.bin) contain', 'the Rx body followed by the guard. Registration uses the same command', 'with `--register` followed by `make catalogue`.', '', '## Limits', '', 'Two of two relocation-qualified, zero raw-equal, zero unmatched.', 'LLVM force-import-all emits 363 failed external import diagnostics per', 'link here with rustc exit 0. Samples are logged. Full diagnostics stay', 'under work/re001-bounded-drain/{plain,first,again}/diagnostics.log.', 'The 33-byte item and 57-byte Arc cleanup controls agree outside checked', 'fields. The 198-byte semaphore close control also', 'agrees outside five checked operands with equal unwind metadata.', 'Panic cleanup outgoing edges remain open. Notify, pop, permit release', 'and contended lock differ in length in the adapted build. The waker referent, actual payload type, CIE,', 'personality, data layout beyond these offsets and whole-ELF identity', 'remain unresolved. The original drain control yields a', '478-byte pop matching 469 raw and all 466 non-field bytes with equal', 'CFI and the same list.rs:416:45 panic site but different path lengths.', 'The adapted wrapper is 458 bytes and has different CFI. Next isolate', 'the permit-release difference (1070 versus 988 bytes).']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['11a4b378102ab8599022fa76413f74a5f542befb00680332df6f9c49d0f8a553  README.md', 'e0347815e58a23c5ce1c054907e7ab7048947b9907d04ed472dfaea6b93e06fb  bodies.bin', '0869968d1172acecc0dbc2044a1ca1afe7d039290ce30ec59174b23d116239cc  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '5b5c1363088fa0e8aebda19dc41732a9b82a887ef05913907bf2c56abdbb8fa5  drain.rs', 'aaf1725b97251b3ed8523f68d2c8fa17ed4f4ce7f3cfc129bf178e0ede296a6a  main.rs', 'f8a7b744d8705ddab81d4f8eb72495e10815ef6d9f041f438bda5721693e6b36  model.py', 'cf76c11698806611e0e83d6547c5b7e6022da20f0cf13018c539418c2df981d9  offline.log', '0ef07098024fbd438ab56e87f60f577ea8ea0da869c9ca7aff871482fe3f4cb3  up.rs', 'bb061c80ec5d1ac603055b0161bf26d430a259b4cbe00744f338f3742b79359a  windows.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def locate(img, tag):
    pc, = [p for p, (name, _) in img.functions.items() if "mpsc..chan..Rx" in name and tag in name]
    return pc


def helpers(src, target, seen):
    for tag, dest, ref in (CLOSE, NOTIFY, SLOW, POP, ADD, LOCK, ITEM, arc.PANIC):
        pc = src.slots[seen[dest]] if ref else seen[dest]
        va = ref or dest
        a, b = src.body(pc), target.body(va)
        print("helper", tag, hex(va), "source/target", len(a), len(b), arc.digest(a), arc.digest(b))
        if len(a) == len(b):
            fields = sorted(q-pc for q in src.fields if pc <= q < pc+len(a))
            mask = {i+j for i in fields for j in range(4)}
            diff = [i for i in range(len(a)) if a[i] != b[i] and i not in mask]
            print("fields", fields, "outside differences", len(diff), diff[:5])
            if va in (0x5a43180, 0x5a8e7c0):
                assert not diff
                for i in fields:
                    kind, name, sym, add = src.fields[pc+i]
                    want, slot, addr = SLOW if va == 0x5a43180 else arc.FREE
                    assert kind == 9 and add == -4 and want in name
                    assert src.slots[arc.destination(a, pc, i)] == sym
                    assert arc.destination(b, va, i) == slot and target.slots[slot] == addr


def plain_pop(plain, target):
    rx = locate(plain, "4drop17")
    body = plain.body(rx)
    assert body[281] == 0xe8 and plain.fields[rx+282][0] == 4
    pc = arc.destination(body, rx, 282)
    va = POP[1]
    a, b = plain.body(pc), target.body(va)
    assert "3pop17" in plain.functions[pc][0] and len(a) == len(b) == 478
    assert index.metadata(plain, pc) == index.metadata(target, va)
    fields = sorted(k-pc for k in plain.fields if pc <= k < pc+len(a))
    assert fields == [126, 468, 474]
    mask = {i+j for i in fields for j in range(4)}
    assert all(a[i] == v for i, v in enumerate(b) if i not in mask)
    print("plain pop control", hex(va), arc.digest(a), arc.digest(b),
          "raw", sum(x == y for x, y in zip(a, b)), "outside", len(a)-len(mask))
    for i in fields:
        kind, name, sym, add = plain.fields[pc+i]
        x, y = arc.destination(a, pc, i), arc.destination(b, va, i)
        assert add == -4
        print("control field", i, kind, add, name, hex(x), hex(y))
        if i == 468:
            assert kind == 2 and x == sym and y == 0x64b0d50
            for img, loc in ((plain, x), (target, y)):
                size, line, col = struct.unpack("<QII", img.read(loc+8, 16))
                assert (line, col) == (416, 45)
                assert img.read(img.slots[loc], size).endswith(b"/src/sync/mpsc/list.rs")
                print("list.rs", size, line, col)
        else:
            tag, slot, dest = arc.FREE if i == 126 else ("unwrap_failed", 0x64df830, 0x1680c10)
            assert kind == 9 and tag in name and y == slot
            assert plain.slots[x] == sym and target.slots[y] == dest


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use check.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    assert arc.digest(target.data) == arc.SHA
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    caller = 0x5a59630
    b = target.body(caller)
    for off in (0x43, 0xdf):
        assert b[off] == 0xe8 and arc.destination(b, caller, off+1) == RX
        print("direct", hex(caller+off), b[off-7:off+5].hex(), hex(RX))
    assert target.body(RX)[0xf3:0xf6] == bytes.fromhex("ff5018")
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    for mode in ("plain", "first", "again"):
        diag = (arc.OUT / mode / "diagnostics.log").read_text().splitlines()
        print(mode, "import diagnostics", len(diag), sorted(set(diag))[:2])
    plain, src, again = map(arc.Build, ("plain", "first", "again"))
    assert src.data == again.data
    print("two identical linked images", arc.digest(src.data))
    sizes = [len(plain.body(locate(plain, tag))) for tag in ("4drop17", "..Guard$LT$$LP$")]
    print("unmodified drain lengths", sizes)
    assert sizes == [638, 220]
    seen = {RX: locate(src, "4drop17")}
    rows, records, bodies = [], [], bytearray()
    binary, ev = HERE / "bodies.bin", HERE / "windows.json"
    for va, end, dep, label in (
        (RX, 0x5aab4bc, "vendored-crates", "Tokio bounded Rx drop"),
        (GUARD, 0x5a483ea, "rust-core", "drop_in_place of bounded Rx drain guard"),
    ):
        assert target.frames[va]["end"] == end
        a, rec = index.scan(src, target, va, seen)
        assert index.metadata(src, seen[va]) == index.metadata(target, va)
        rows.append(dict(
            id=f"node115-foundation-bounded-drain-{va:x}",
            label=label + ", shared handle and Instant layout witness",
            component="foundation", dependency=dep, target="node115", start=va, end=end,
            target_body_sha256=rec["target_body_sha256"],
            source=dict(path=str(binary), encoding="binary", offset=len(bodies), body_sha256=arc.digest(a)),
            source_kind="rustc 1.95.0 ThinLTO with adapted Tokio 1.53.1 drain and message model",
            boundary_basis="Complete .text FDE with direct caller and equal CFI and LSDA",
            evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", len(rows), "relocations"])))
        records.append(rec)
        bodies.extend(a)
    assert len(set(seen.values())) == len(seen)
    print("existing semaphore close control")
    index.scan(src, target, CLOSE[1], seen)
    plain_pop(plain, target)
    helpers(src, target, seen)
    result = dict(target_sha256=arc.SHA, windows=records)
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: bytes(bodies)}
    pins = {str(k): arc.digest(v) for k, v in files.items()}
    registry = arc.load()
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and any(w["start"] < r["end"] and w["end"] > r["start"] for r in rows)]
    if "--register" in sys.argv:
        assert all(w in rows for w in overlaps), [w["id"] for w in overlaps]
        for path, data in files.items():
            path.write_bytes(data)
        arc.upsert_windows(rows, shard=arc.SHARD, evidence=pins)
    else:
        assert len(overlaps) == 2 and all(r in overlaps for r in rows)
        assert all(path.read_bytes() == data for path, data in files.items())
        assert all(registry["evidence_sha256"][k] == v for k, v in pins.items())
    print("two dependency FDEs", len(bodies), "raw", sum(r["raw_equal_bytes"] for r in records),
          "outside", sum(r["unmasked_equal_bytes"] for r in records))


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
