"""RE-001 #3929. Two orderbook descriptions under the exchange row writers."""
import csv
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

ITEMS = Path("research/work-items")
HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
reader = runpy.run_path(str(ITEMS/"RE-001-node115-fee-volume-writers/census.py"))["reader"]
from byte_progress import compare
from fde_extents import eh_frame_records
from vaults_registry_i3925 import load, upsert_windows

CASES = {
    0x2d39480: ("perp-rows", 0x23ddd90, 0x23ddf4f, "Perpetual"),
    0x2d39ad0: ("trailing-text", 0x23e02c0, 0x23e0568, "Spot"),
}
BIND = dict(above=0x616c7d, below=0x616c78, scale=0x5ed748, str=0x24a7c50, writer=0x64512e0,
            string=0x2cefcb0, message=0x616dd3, debug=0x6451a00, string_loc=0x6451310,
            nested=0x64512e0, error_text=0x6166cc, reserve=0x231e050)
WRITER = [0x2df70d0, 24, 8, 0x2cefa50, 0x2cef940, 0x2dd34d0]
DEBUG = [0, 0, 1, 0x2cef920]
HELPERS = [BIND["str"], 0x44e5c20, BIND["string"], DEBUG[3], WRITER[5],
           WRITER[0], WRITER[3], WRITER[4], WRITER[0], WRITER[3], WRITER[4]]
sha = reader.digest


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 — Perpetual and spot trailing-order descriptions', '', 'Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'Reference 8310eb9258. Two empty-attribution RE-001 residual-ledger-s3', 'rows. Orderbook, following the corresponding RE-006 descriptions.', 'No gate request.', '', '## Observations', '', 'ELF virtual addresses, exclusive ends. comparison.json retains target', 'bytes, compiler hashes and raw differences, caller sites, destinations,', 'metadata links, exception tables and uncredited helpers.', '', '| FDE | Parent and call | Source packet | Raw equal | Fixed equal |', '| --- | --- | --- | --- | --- |', '| 0x2d39480..0x2d39aca | 0x23ddd90 at 0x23ddf4f | RE-006-i3915-perp-rows | 1355/1610 | 1354/1354 |', '| 0x2d39ad0..0x2d3a15b | 0x23e02c0 at 0x23e0568 | RE-006-i3915-trailing-text | 1395/1675 | 1395/1395 |', '', 'The first formatter references l1/src/perp_meta.rs at 163:38 and', '287:28. The second references l1/src/spot_meta.rs at 590:25 and', '1055:9. These Locations distinguish the markets independently of the', 'earlier formatter comparisons. See RE-010-node115-exchange-perp-stored-description', 'for the first parent. Both load above and below at 0x616c7d and', '0x616c78 and the same 2048-byte scaling table at 0x5ed748. Their', 'string adapters at 0x24a7c50 and 0x2cefcb0 both use 0x64df720.', '', 'The writer vtable at 0x64512e0 contains size 24, alignment 8 and four', 'relative pointers to 0x2df70d0, 0x2cefa50, 0x2cef940 and 0x2dd34d0.', 'The last function references that very table again. The earlier', '0x5a20e80 path used a second table for this edge. Its separate', 'drop and write implementations agree at the same three local endpoints', 'here. The Debug table at 0x6451a00 contains a null drop, size zero,', 'alignment one and 0x2cef920. Eleven supporting comparisons describe', 'eight distinct targets. None gets credit.', '', '## Inference and comparison', '', 'The RE-006 models format activation, retracement and best conditions', 'using market metadata. Matching them and checking the selected market', 'Locations supports the orderbook allocation. This does not assign the', 'exchange parents. Each reference verifier rebuilds its own Rust', 'projection twice and checks unplaced.bin. bodies.bin concatenates just', 'the two compiler sections at input offsets 4102 and zero. The peer', 'placements 0x5a20830 and 0x5a20e80 receive no additional credit.', '', 'Two relocation-qualified bodies, zero raw equal. Only the 64 and 70', 'four-byte compiler PC32, PLT32 and GOTPCREL fields with addend -4 are', 'excluded. check.py binds changed destinations explicitly, retaining', 'the reference bindings for the other roles. It checks all bytes after', 'placement, shared scalar and literal contents, writer and Debug slots,', 'CIE, FDE size, range, augmentation and CFI apart from the CIE link,', 'initial PC and LSDA pointer. Both LSDAs match over 96 and 108 bytes.', 'Each single-bit mutation, shortened or extended body and altered', 'displacement fails full equality. Altered displacements alone survive', 'the masked comparison.', '', '## Reproduce', '', 'From repository root on Linux x86-64 with rustc 1.95.0 (LLVM 22.1.2),', 'Python 3.12, Capstone 5 and pyelftools. The two existing probes use', 'edition 2024, checked overflow, O3, PIE amount rlib, PIC staticlib,', 'ThinLTO, four units and saved objects. Only independent Rust tests run.', 'Ten tests cover layouts, sentinels, rounding, scaling and invalid', 'metadata. build.sh checks their source manifests and both replay logs.', '', '    set -eo pipefail', '    p=research/work-items/RE-001-node115-residual-trailing-descriptions', '    (cd "$p" && sha256sum -c MANIFEST.sha256)', '    bash "$p/build.sh"', '    python3 "$p/check.py" | diff -u "$p/offline.log" -', '    python3 tools/byte_window_overlaps.py', '    make verify catalogue-check', '', 'Use --register on check.py before make catalogue for initial registration.', '', '## Remaining gaps', '', 'The market Locations bind by role, with different projection file names', 'and line numbers. No original source naming, parent, allocator, reserve,', 'core panic, transitive vtable, whole-ELF or runtime equivalence claim.', "Next compare the spot row producer's cleanup at 0x23e02c0."]

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['edb18717aa3aeb4d611ec6e06ccc89e1f0559dc38f90931303319894877f7b39  README.md', 'fe300e89990fb4414ae165cdea83e122aa3287616021261fdfa89ad872173212  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '0f5ad93438c62d006522e7c37a88a98ca5511866150248e0f7b898d4cd48e30a  comparison.json', 'f56a36f2e80350baab8d4a3386573f6005018e202a71895b1083a00a8361f735  bodies.bin', '94b9ec76c06ca7ef02cebbc4bf149dc7ec766acf3897bfc7c78235c026bf3c7f  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def verify(t, idx, a, record, meta, blob, offset):
    fde = idx[a]
    n = t.fde[a]-a
    assert n == record["entry"]["end"]-record["entry"]["start"]
    raw = t.read(a, n)
    off = offset+record["offset"]
    code = blob[off:off+n]
    assert len(code) == n and sha(code) == record["raw_sha256"]
    fields = []
    placed = bytearray(code)
    for r in record["relocations"]:
        key = r["role"]
        dest = BIND.get(key, r["dest"])
        q = r["offset"]
        assert r["kind"] in (2, 4, 9) and r["width"] == 4 and r["addend"] == -4
        assert code[q:q+4] == bytes(4) and t.dest(a, r) == dest
        struct.pack_into("<i", placed, q, dest-a-q-4)
        fields.append(dict(r, dest=dest))
        if key in meta:
            m = meta[key]
            if "length" in m:
                assert sha(t.read(dest, m["length"])) == m["sha256"]
            elif "slots" in m:
                for pos, val in enumerate(DEBUG if key == "debug" else WRITER):
                    va = dest+8*pos
                    if 8*pos in m["slots"]:
                        assert t.rela[va] == (8, 0, val) and val in t.fde
                    else:
                        assert va not in t.rela and int.from_bytes(t.read(va, 8), "little") == val
            else:
                assert t.location(dest) == m["target"]
        if r["kind"] == 9:
            assert t.rela[dest][0] in (6, 8)
    assert placed == raw and placed != raw[:-1] and placed != raw+b"\0"
    stats = compare(code, raw, fields)
    assert stats["relocation_qualified"]
    for i in range(n):
        bad = bytearray(raw)
        bad[i] ^= 1
        assert bad != placed
    for field in fields:
        bad = bytearray(raw)
        bad[field["offset"]] ^= 1
        assert compare(code, bad, fields)["relocation_qualified"] and bad != placed
    cie = bytes.fromhex(record["cie"])
    assert t.read(fde["cie"], len(cie)) == cie
    old = bytes.fromhex(record["target_fde"])
    cur = t.read(fde["fde"], len(old))
    assert len(cur) == int.from_bytes(cur[:4], "little")+4
    lsda = bytes.fromhex(record["lsda"])
    assert old[12:17] == cur[12:17] and old[21 if lsda else 17:] == cur[21 if lsda else 17:]
    assert bool(fde["lsda"]) == bool(lsda)
    if lsda:
        assert t.read(fde["lsda"], len(lsda)) == lsda
    return dict(start=a, end=a+n, fde=fde, symbol=record["symbol"], source_body_sha256=sha(code),
                target_body_sha256=sha(raw), target_fde=cur.hex(), lsda=lsda.hex(), relocations=fields,
                comparison=stats, peer=record["entry"]["start"], input_offset=off), code


def check():
    t = reader.Target()
    print("Linux x86-64 #115", reader.SHA)
    idx = {r["start"]: r for r in eh_frame_records(t.b)[1]}
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        scope = {r[0]: r for r in csv.reader(f, delimiter="\t") if not r[-1]}
    records, code, helpers = [], b"", []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, (suffix, parent, pc, label) in CASES.items():
        packet = ITEMS/("RE-006-i3915-"+suffix)
        doc = json.loads((packet/"windows.json").read_text())
        assert doc["target"]["sha256"] == reader.SHA
        c = doc.get("condition", doc)
        blob = (packet/"unplaced.bin").read_bytes()
        assert int(scope[hex(a)][1], 16) == t.fde[a]
        assert (pc, 5, "call", hex(a)) in md.disasm_lite(t.read(parent, t.fde[parent]-parent), parent)
        r, b = verify(t, idx, a, c["results"][0], c["metadata"], blob, c.get("offset", 0))
        r.update(source_offset=len(code), parent=parent, call=pc, caller_bytes=t.read(pc-16, 21).hex(),
                 packet=str(packet), target_hex=t.read(a, len(b)).hex())
        records.append(r)
        code += b
        print(hex(a), hex(r["end"]), len(r["relocations"]), "fields", r["comparison"]["raw_equal_bytes"],
              "raw", r["comparison"]["non_relocation_bytes"], "fixed", len(r["lsda"])//2, "LSDA")
        if suffix == "trailing-text":
            for h, old in zip(HELPERS, c["results"][1:], strict=True):
                detail, _ = verify(t, idx, h, old, c["metadata"], blob, 0)
                helpers.append(detail)
                print("support", hex(h), detail["end"]-h)
    assert t.rela[0x64e5a68] == (8, 0, 0x44e5c20)
    print("Rejected bit flips at every byte, redirected operands and changed lengths")
    return code, dict(target_sha256=reader.SHA, records=records, uncredited_helpers=helpers,
                      writer=WRITER, debug=DEBUG)


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__ and sys.argv[1:] in ([], ["--register"], ["--write"])
    code, doc = check()
    path = HERE/"comparison.json"
    files = {path: (json.dumps(doc, indent=2)+"\n").encode(), HERE/"bodies.bin": code}
    for p, b in files.items():
        if sys.argv[1:]:
            p.write_bytes(b)
        assert p.read_bytes() == b
        print(sha(b), p.name)
    if sys.argv[1:] == ["--register"]:
        assert HERE.parent == ITEMS
        existing = load()["windows"]
        delta = []
        for i, r in enumerate(doc["records"]):
            a = r["start"]
            key = f"node115-residual-trailing-descriptions-{a:x}"
            for w in existing:
                if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > a:
                    assert w["id"] == key
            delta.append(dict(id=key, target="node115", component="orderbook", start=a, end=r["end"],
                              label=f"{CASES[a][3]} trailing order description under exchange ({a:#x})",
                              source_kind="Rust 1.95.0 RE-006 ThinLTO order description",
                              evidence=str(path), boundary_basis="Full FDE, row call, STT_FUNC, CFI and LSDA",
                              source=dict(path=str(HERE/"bodies.bin"), encoding="binary", offset=r["source_offset"],
                                          length=r["end"]-a, body_sha256=r["source_body_sha256"]),
                              target_body_sha256=r["target_body_sha256"],
                              relocations=dict(path=str(path), pointer=["records", i, "relocations"])))
        upsert_windows(delta, shard="research/byte-windows/fp-orderbook.json",
                       evidence={str(p): sha(b) for p, b in files.items()})
