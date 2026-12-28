"""RE-001 #3929. Two field-u L1Map placements with MessagePack sequence edges."""
import csv
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
base = runpy.run_path(str(ITEMS/"RE-001-node115-l1map-serialize-s208/compare.py"))
R = base["R"]
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

ROWS = {
    0x2d57710: (0x23f9df0, 0x23fa0c0, 0x2267cb0, 0x2291e00),
    0x2d57e20: (0x23fa660, 0x23fa930, 0x21faaa0, 0x228ff80),
}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Does field u use a map header or a sequence of pairs?', '', 'Foundation, Linux x86-64 node #115, artifacts/node/115/hl-node', 'SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference 8601f56194. Static comparison. No gate requested.', '', '## Evidence', '', 'Both empty-attribution residuals appear among copies_not_registered in', 'RE-001-node115-l1map-serialize-s208. Its map probe matches the caller', 'bytes but leaves the collector unverified. These two calls reach', 'rmp-serde collect_seq. The wire distinction matters because a map and', 'an array of pairs have different MessagePack tags.', '', '| Parent | Field call | FDE | Collector | Pair serializer |', '|---|---|---|---|---|', '| 0x23f9df0 | 0x23fa0c0 | 0x2d57710..0x2d577f4 | 0x2267cb0 | 0x2291e00 |', '| 0x23fa660 | 0x23fa930 | 0x2d57e20..0x2d57f04 | 0x21faaa0 | 0x228ff80 |', '', 'ELF virtual addresses with exclusive ends. Each parent references', '0x5ed2d8 (u), length one, and calls write_str at 0x25e8750 before', 'passing the map at rsp+0x90. Both 228-byte writers construct the ring', 'or tree iterator and call their collector at +0xd6. Both 1,451-byte', 'collectors call write_array_len (0x25e7940) at +0xa9, advance the', 'ring pointer by 0xd0 at +0x1ce, take the second field at +8, call', 'BTreeMap iterator next (0x2386e50) at +0x203 on the tree path and', 'call a tuple serializer at +0x24e. Names follow the existing', 'node115-w20-rmp-serde-a and node115-w20-sysroot-mono registrations.', 'comparison.json retains the checked edge bytes and both full bodies.', 'The L1Map attribution follows the two representations, matching', 'iterator layout and the rebuilt Serialize implementation.', '', '## Implementation and controls', '', 'build.sh reuses the MIT workspace of RE-001-node115-l1map-serialize-s208', 'in scratch and changes the Serialize call to collect_seq. Its u64 key', 'and 200-byte value are layout probes. Two fresh builds produce a single', '228-byte STT_FUNC with one R_X86_64_PLT32 at +215, addend -4. Both', 'placements match 224/228 raw and 224/224 outside the field. CIE, CFA', 'program and range agree and there is no LSDA. Placing the respective', 'observed collector VA minus four minus field VA reproduces each body.', 'Bit-zero mutations of every byte, a one-byte shorter frame, moving each', 'destination one byte and substituting the prior 0x22487c0 all fail.', '', 'As a control the original collect_map probe yields identical unlinked', 'bytes, with a different relocation symbol. The checker requires the', 'collect_seq symbol and follows the target edges. The registry shares', 'the original unlinked.bin only after both fresh builds match it. These', 'are two placements of an existing body. No additional unique body or', 'helper credit. Tests cover empty and wrapped rings, tree order, the', 'array-of-pairs prefix and the 127/128 transition using small values.', 'Concrete application types, other callers, collector internals,', 'independent link placement, global data, vtables and full identity', 'remain open. Next trace the non-shared value serializers under the', 'two tuple calls.', '', '## Reproduce', '', 'Linux x86-64, Python 3.12.3, Capstone 5.0.7, Rust 1.95.0, ThinLTO,', '16 CGUs, overflow checks, serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.14.', 'From repository root. Only independent tests execute.', '', '    set -eo pipefail', '    p=research/work-items/RE-001-node115-field-u-sequence', '    (cd "$p" && sha256sum -c MANIFEST.sha256)', '    CARGO_BUILD_JOBS=2 python3 research/work-items/RE-001-node115-l1map-serialize-s208/compare.py work/i69map1 --build', '    bash "$p/build.sh" i69seq1', '    bash "$p/build.sh" i69seq2', '    python3 "$p/check.py" work/i69seq1 work/i69seq2 | diff -u "$p/offline.log" -', '    python3 -m unittest tests.test_l1map_serialize_s208_115', '    make verify catalogue-check', '', 'For initial registration append --register to the checker command and', 'run make catalogue. Registration uses vaults_registry_i3925 with the', 'fp-foundation shard.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['a7e783b9acb19363ca5c184592112bce3273cb2788d35595720c2b62d8fed688  README.md', '181c199fd9cd7ea266b614a7e5ee1f894d6ef2e46ec405c3c7c9dc8d8d11599d  tests.rs', 'c372cd7e22499916bc7fbeac87d40c076e5c4482af3bef3db9a056221c8eb993  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'fc3cd5ea0303a0a7c1c175ba8db61e5f9c4f27a00c4a289b32e6bd06b1bd44aa  comparison.json', 'a5459f62eb0e579be456ceef0b0c4d0d91fb7a50bb4de4a6f99995f0a36bbfe3  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def call(ops, address, dest):
    op = ops[address]
    assert op.mnemonic == "call" and op.op_str == hex(dest)
    return dict(site=address, destination=dest, raw=op.bytes.hex())


def inspect(im, image, root):
    (path, name, body, fields), = base["extract"](root/"target")
    (rel, (kind, symbol)), = fields
    assert kind == "symbol" and "Serializer$GT$11collect_seq" in symbol
    assert len(body) == 228 and rel == dict(offset=215, width=4, kind=4, addend=-4)
    obj = unwind.Object(path.read_bytes())
    frame, = [obj.frame(s, o) for names, s, o, _ in obj.functions() if name in names]
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as src:
        scope = {r[0]: r[1:] for r in csv.reader(src, delimiter="\t") if not r[-1]}
    records = []
    for start, (parent, site, dest, pair) in ROWS.items():
        assert scope[hex(start)][:3] == [hex(start+228), "228", ""]
        native = im.body(start)
        actual = image.frame(start)
        assert actual["range"] == 228 and actual["lsda"] is None
        status = unwind.cause(frame, actual)
        assert status in ("equal", "padding")
        assert unwind.cause(dict(frame, range=227), actual) == "range"
        assert len(im.body(parent)) == 1013 and len(im.body(dest)) == 1451
        ops = {i.address: i for i in base["instructions"](im, parent)}
        k = site-40
        assert ops[k].mnemonic == "lea" and im.operand(k, 3) == 0x5ed2d8
        assert im.at(0x5ed2d8, 1) == b"u" and ops[k+7].op_str == "edx, 1"
        assert ops[site-14].op_str == "rsi, [rsp + 0x90]"
        edges = [call(ops, site-25, 0x25e8750), call(ops, site, start)]
        local = {i.address: i for i in base["instructions"](im, start)}
        edges.append(call(local, start+214, dest))
        sub = {i.address: i for i in base["instructions"](im, dest)}
        for delta, target in [(0xa9, 0x25e7940), (0x203, 0x2386e50), (0x24e, pair)]:
            edges.append(call(sub, dest+delta, target))
        assert sub[dest+0x1ce].op_str == "rax, [r13 + 0xd0]"
        assert sub[dest+0x1dd].op_str == "rbx, [r13 + 8]"
        stats = base["masked_compare"](body, native, [rel])
        assert stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 224
        placed = base["link"](start, body, [dict(rel, destination=dest)])
        assert placed == native
        for other in (dest+1, 0x22487c0):
            assert base["link"](start, body, [dict(rel, destination=other)]) != native
        for i in range(228):
            damaged = bytearray(native)
            damaged[i] ^= 1
            assert base["masked_compare"](body, damaged, [rel])["relocation_qualified"] == (215 <= i < 219)
            assert placed != damaged
        records.append(dict(source_offset=0, source_body_sha256=R.digest(body), start=start, end=start+228, target_body_sha256=R.digest(native),
                            target_hex=native.hex(), parent=parent, caller_hex=im.at(k,45).hex(),
                            collector_hex=im.at(dest+0x1ce, 19).hex(), edges=edges,
                            relocations=[rel], comparison=stats, unwind=status, fde=actual["fde"],
                            compiled_cfa=frame["cfa"].hex(), target_cfa=actual["cfa"].hex()))
    return body, dict(target_sha256=R.SHA, symbol=name, callee=symbol, records=records)


def register(doc, body, report):
    assert HERE.parent == ITEMS
    ev = str(HERE/"comparison.json")
    src = str(base["HERE"].relative_to(Path.cwd())/"unlinked.bin")
    windows = []
    existing = load()["windows"]
    for i, r in enumerate(doc["records"]):
        a = r["start"]
        key = f"node115-field-u-sequence-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > a:
                assert w["id"] == key
        windows.append(dict(id=key, component="foundation", target="node115",
                            start=a, end=r["end"], evidence=ev,
                            label=f"L1Map field u, 208-byte pairs to collect_seq at {r['edges'][2]['destination']:#x} [same body as 0x2d56200]",
                            boundary_basis="Complete FDE, direct caller and post-ThinLTO STT_FUNC",
                            source_kind="Rust 1.95.0 ThinLTO L1Map::serialize",
                            source=dict(path=src, offset=0, length=228, encoding="binary",
                                        body_sha256=R.digest(body)),
                            target_body_sha256=r["target_body_sha256"],
                            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    upsert_windows(windows, shard="research/byte-windows/fp-foundation.json",
                   evidence={src: R.digest(body), ev: R.digest(report)})


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])
    data = R.NODE.read_bytes()
    assert R.digest(data) == R.SHA
    im, image = R.Image(data), unwind.Image(data, unwind.TARGET_NAMES)
    left, right = map(Path, sys.argv[1:3])
    assert left.resolve() != right.resolve()
    body, doc = inspect(im, image, left)
    assert (body, doc) == inspect(im, image, right)
    assert body == (base["HERE"]/"unlinked.bin").read_bytes()
    report = (json.dumps(doc, indent=2)+"\n").encode()
    if sys.argv[3:] == ["--write"]:
        (HERE/"comparison.json").write_bytes(report)
    assert (HERE/"comparison.json").read_bytes() == report
    print("Linux x86-64 #115", R.SHA)
    print("unlinked", R.digest(body), "comparison", R.digest(report))
    for r in doc["records"]:
        print(hex(r["start"]), hex(r["end"]), r["comparison"]["raw_equal_bytes"],
              "raw, 224/224 stable, unwind", r["unwind"])
    print("Two builds agree. All byte, shorter frame and redirected call controls rejected.")
    if sys.argv[3:] == ["--register"]:
        register(doc, body, report)
