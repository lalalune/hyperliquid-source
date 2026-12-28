"""#3929. Spot payload drop glue. Two placements share all eight bindings."""
import csv
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
field = runpy.run_path(str(ITEMS/"RE-001-node115-residual-spot-fields/check.py"))
prior, reader, sha = field["prior"], field["reader"], field["sha"]
decode, body = field["decode"], field["body"]
from byte_progress import compare
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

PRIMARY, TWIN = 0x2c89630, 0x2ddcbf0
ROWS = {PRIMARY: [(0x2bedf20, 0x2bee38d), (0x2bedf20, 0x2bee4b0)],
        TWIN: [(0x2d1d880, 0x2d1e7f7), (0x2d21c80, 0x2d22590)]}
DEALLOC, ENTRY, ITER = 0x64df4a0, 0x23023a0, 0x24432e0


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 Spot payload cleanup with 648-byte entries', '', 'Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Does the spot path have the same aggregate destructor as the 632-byte', 'entry path after changing the contained element size?', '', '## Evidence', '', 'The system spot order FDE at 0x2bedf20 calls 0x2c89630 at 0x2bee38d', 'and 0x2bee4b0. See RE-006-node115-orderbook-spot-system-order-match and', 'the payload drops in RE-010-node115-order-waiting-statuses. The second', 'placement at 0x2ddcbf0 has calls at 0x2d1e7f7 from 0x2d1d880 and', '0x2d22590 from 0x2d21c80. All four sites are decoded from their FDE starts.', '', 'Both bodies iterate in 0x288-byte steps and call 0x23023a0 for each', 'entry. That target is independently compared as the 648-byte spot record', 'in RE-010-i3919-exchange-entry-drop. Both also call 0x24432e0 twice', 'and reference 0x64df4a0 five times. See RE-002-node115-wave20-mono-link', 'for the BTreeMap iterator. Attribute the compiler drop glue to rust-core', 'in exchange following the entry-drop packet. The observation supports a', 'shared payload layout. The underlying application type remains inferred.', '', '| Complete FDE | Raw | Outside fields | Interpretation |', '|---|---:|---:|---|', '| 0x2c89630..0x2c89878 | 552/584 | 552/552 | spot aggregate |', '| 0x2ddcbf0..0x2ddce38 | 552/584 | 552/552 | same destructor, second placement |', '', '## Controls and limits', '', 'Reuse the independent MIT RE-012-i3927-node-runtime-first-party-logic-wave11', 'harness with the opaque element increased from 79 to 81 u64 words.', 'The old 632-byte target 0x2c85af0 rejects the new probe at +59 and +79.', 'One unlinked STT_FUNC body is retained once in bodies.bin. The two', 'placements share every destination. They are one implementation for', 'coverage reasoning. Three PLT32 and five GOTPCREL operands all have', 'width four and addend -4. Applying S+A-P with observed destinations gives', 'each unique full body. This does not predict the linked addresses.', 'comparison.json records targets, symbols, raw bytes, relocation offsets,', 'caller sites and normalized unwind. There is no LSDA. Each bit-zero', 'mutation fails stable comparison or destination equality. Reducing the', 'frame range by one is rejected.', '', "The probe's no-inline element destructor is a stand-in. No claims for", 'its contents, the imported allocator, exact payload fields, other callers,', 'the enclosing exchange routines, or global data, vtable or unwind closure.', 'Next trace both callers of the second placement back to their entry owners.', '', '## Replay', '', 'From repository root on Linux x86-64 with Python 3, Capstone, pyelftools,', 'and Rust 1.95.0, offline locked release ThinLTO, overflow checks, 16', 'codegen units and jemallocator. Only independent tests execute.', '', '    set -eo pipefail', '    p=research/work-items/RE-001-node115-residual-spot-cleanup', '    (cd "$p" && sha256sum -c MANIFEST.sha256)', '    bash "$p/build.sh" work/drop-left', '    bash "$p/build.sh" work/drop-right', '    python3 "$p/check.py" work/drop-left work/drop-right |diff -u "$p/offline.log" -', '    python3 tools/byte_window_overlaps.py', '    make verify catalogue-check', '', 'Append --register to check.py and run make catalogue for initial registration.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['e981d4fc4f8789d3e86fd02829d3bd74a1962f97c9464c360810e709f7b5dcf6  README.md', '8b7869dfc6ca72029105330faed61e0f19cf9e5d04a869453fcc896c4a28bf36  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'aa6d7fe24ed6bf951ebc323207356b0c939cae55d52dbc6061dee049bcc05bef  bodies.bin', '0c972a5d9fda8663523d7340b9460db762c81df3897f9604f757d0ec44e33e83  comparison.json', '8ce2e2585d2233595777e0c62b3f7848322de204c519cc87940ac2aa11a28057  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def get(root):
    matches = []
    for obj in (root/"target/release/deps").glob("node_runtime*.rcgu.o"):
        data = obj.read_bytes()
        if data.startswith(b"\x7fELF"):
            for sym, code, ops in reader.Object(data).functions():
                if "S584" in sym and "drop_in_place" in sym:
                    matches.append((sym, code, ops, data))
    f, = matches
    return f


def inspect(t, root):
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        scope = {r[0]: r for r in csv.reader(f, delimiter="\t") if not r[-1]}
    sym, code, ops, obj = get(root)
    mask = prior["fields"](ops)
    control = compare(code, body(t, 0x2c85af0), mask)
    assert control["non_relocation_difference_offsets"] == [59, 79]
    records = []
    for a, calls in ROWS.items():
        raw = body(t, a)
        assert scope[hex(a)][1:4] == [hex(a+584), "584", ""] and len(raw) == 584
        callers = []
        for parent, site in calls:
            op = decode(t, parent)[site]
            assert op.mnemonic == "call" and op.op_str == hex(a)
            callers.append(dict(start=parent, end=t.fde[parent], site=site, call=op.bytes.hex()))
        stats = compare(code, raw, mask)
        assert stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 552
        bound, fields, placed = [], set(), bytearray(code)
        dests = [ENTRY, DEALLOC, DEALLOC, DEALLOC, ITER, DEALLOC, ITER, DEALLOC]
        for (q, kind, add, callee), dest in zip(ops, dests, strict=True):
            assert kind == (9 if dest == DEALLOC else 4) and add == -4 and code[q:q+4] == bytes(4)
            assert {ENTRY: "NoUnw648", ITER: "IntoIter", DEALLOC: "_rjem_sdallocx"}[dest] in callee
            assert t.dest(a, dict(offset=q, addend=add)) == dest
            placed[q:q+4] = (dest-a-q+add).to_bytes(4, "little", signed=True)
            bound.append(dict(offset=q, symbol=callee, target=dest))
            fields.update(range(q, q+4))
        assert placed == raw and t.b.count(raw) == 1
        for j in range(584):
            bad = bytearray(raw)
            bad[j] ^= 1
            assert compare(code, bad, mask)["relocation_qualified"] == (j in fields)
            if j in fields:
                q, = [op[0] for op in ops if op[0] <= j < op[0]+4]
                dest, = [r["target"] for r in bound if r["offset"] == q]
                assert a+q+4+int.from_bytes(bad[q:q+4], "little", signed=True) != dest
        records.append(dict(start=a, end=t.fde[a], callers=callers,
                            source_offset=0, source_body_sha256=sha(code), symbol=sym,
                            target_body_sha256=sha(raw), target_hex=raw.hex(), relocations=mask,
                            bindings=bound, comparison=stats,
                            frame=prior["frame"](obj, sym, image.frame(a))))
    assert records[0]["bindings"] == records[1]["bindings"]
    return code, dict(target_sha256=reader.SHA, records=records, control_632=control)


def register(doc, files):
    assert HERE.parent == ITEMS
    src, ev = map(str, files)
    existing = load()["windows"]
    windows = []
    for i, r in enumerate(doc["records"]):
        a = r["start"]
        key = f"node115-residual-spot-cleanup-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > a:
                assert w["id"] == key
        label = "Spot payload drop_in_place with 648-byte entries"
        if a == TWIN:
            label += " [FDE twin of 0x2c89630, same eight bindings]"
        windows.append(dict(id=key, component="exchange", dependency="rust-core", target="node115",
                            start=a, end=r["end"], evidence=ev, label=label,
                            boundary_basis="Complete FDE, direct callers, STT_FUNC and matching unwind",
                            source_kind="Rust 1.95.0 ThinLTO compiler drop glue",
                            source=dict(path=src, offset=0, length=584, encoding="binary",
                                        body_sha256=r["source_body_sha256"]),
                            target_body_sha256=r["target_body_sha256"],
                            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    upsert_windows(windows, shard="research/byte-windows/dep-rust-core-02.json",
                   evidence={str(p): sha(b) for p, b in files.items()})


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])
    t = reader.Target()
    left, right = map(Path, sys.argv[1:3])
    assert left.resolve() != right.resolve()
    blob, doc = inspect(t, left)
    assert (blob, doc) == inspect(t, right)
    files = {HERE/"bodies.bin": blob, HERE/"comparison.json": (json.dumps(doc, indent=2)+"\n").encode()}
    for path, data in files.items():
        if sys.argv[3:]:
            path.write_bytes(data)
        assert path.read_bytes() == data
        print(sha(data), path.name)
    print("Linux x86-64 #115", reader.SHA)
    for r in doc["records"]:
        s = r["comparison"]
        print(hex(r["start"]), hex(r["end"]), s["raw_equal_bytes"], "raw,",
              s["equal_non_relocation_bytes"], "outside", len(r["bindings"]), "operands")
    print("Both builds agree. Stable mutations, call redirects, shorter frames rejected.")
    if sys.argv[3:] == ["--register"]:
        register(doc, files)
