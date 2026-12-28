"""RE-001 #3929. Compare the 96- and 80-byte L1Map split instances."""
import csv
import json
from pathlib import Path
import runpy
import sys

import capstone

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
prior = runpy.run_path(str(ITEMS/"RE-001-node115-fee-volume-writers/census.py"))
from byte_progress import compare
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

sha, reader = prior["sha"], prior["reader"]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CASES = {
    0x2dd0650: (6, 0x28ad910, 0x1cd2110, 0x1cd03e0, 0x24c4810, 0x23805e0, 0x2480960, 0x2df3600),
    0x2dd1180: (4, 0x28ac490, 0x1cd17c0, 0x1cd0030, 0x24c4620, 0x23766d0, 0x2484180, 0x2def990),
    0x2dd1680: (4, 0x28aced0, 0x1cd17c0, 0x1cd0030, 0x24c4620, 0x236f460, 0x2483f20, 0x2df1730),
}


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 Tracker map splits with 96- and 80-byte rows', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Static question. Can the 48-byte bridge map split probe explain three', 'unattributed tracker splits after accounting for their different strides?', '', '## Observations', '', 'Each parent adds 24 to RSI and passes the cutoff by address to a complete', '1,276-byte FDE. Each body calls a tree splitter and a wrapped deque', 'partition helper. The 96-byte instance scales index times three by 32.', 'Both 80-byte instances scale index times five by 16. Their tree helper', 'pair and partition helper coincide. Their two vector calls, two iterator', 'cleanup calls and final map cleanup use distinct targets.', '', '| Parent call | Start..end exclusive | Partition | Stride | Raw | Outside fields |', '|---|---|---|---:|---:|---:|', '| 0x28ad950 | 0x2dd0650..0x2dd0b4c | 0x24c4810 | 96 | 1198 | 1196/1196 |', '| 0x28ac4d0 | 0x2dd1180..0x2dd167c | 0x24c4620 | 80 | 1197 | 1196/1196 |', '| 0x28acf10 | 0x2dd1680..0x2dd1b7c | 0x24c4620 | 80 | 1198 | 1196/1196 |', '', 'See RE-008-node115-consensus-low-ring-lower-bound for the 96-byte', 'partition and RE-010-node115-digest-tracker for the two 80-byte caller', 'paths. The latter packet describes the replacement with the suffix and', 'the unsigned cutoff comparisons. Assign the shared base L1Map method', 'to foundation following RE-010-i3912-direct-action-serializers. Tracker', 'roles are inferred from callers. The probe does not establish the', 'concrete row names or fields.', '', '## Probe and controls', '', 'Reuse the independent MIT RE-011-i3917-bridge-fde-wave7 harness with', 'six or four extra u64 words in the entry. The type name Entry40 stays', 'unchanged in the probe. Its payload is a layout model only. The probe', 'calls split_off, including rechecking both resulting trees for conversion', 'to a deque below 32 rows. The inherited tests cover split boundaries,', 'order, tree conversion and partially consumed iterator destruction.', '', 'Two clean builds agree. bodies.bin holds **two** unlinked symbols.', 'The last two records intentionally reference the same 80-byte-row symbol.', 'They cover distinct FDE placements. Five bindings differ at +523, +633,', '+798, +850 and +1258. comparison.json includes full raw target strings,', 'all symbol operands, masks and observed destinations. Each body has nine', 'PLT32, eight GOTPCREL and three PC32 operands of four bytes with addend', '-4. Using the observed destinations and S+A-P yields unique full matches.', 'This checks placement consistency and does not independently resolve the', 'linker symbols. The 48-byte-row bridge body at 0x3cecbf0 and opposite', 'stride build both fail. Every low-bit mutation fails stable comparison', 'or destination binding. A one-byte unwind range change fails.', '', '## Reproduce', '', 'Linux x86-64, Python 3, Capstone, pyelftools and locked Rust 1.95.0', 'ThinLTO builds with 16 codegen units, overflow checks and jemallocator.', 'The build script records all flags and the exact source change. Only', 'independent tests run. From repository root use fresh directories.', '', '    set -eo pipefail', '    p=research/work-items/RE-001-node115-residual-tracker-splits', '    (cd "$p" && sha256sum -c MANIFEST.sha256)', '    bash "$p/build.sh" work/split-left', '    bash "$p/build.sh" work/split-right', '    python3 "$p/check.py" work/split-left work/split-right | diff -u "$p/offline.log" -', '    python3 tools/byte_window_overlaps.py', '    make verify catalogue-check', '', 'Append --register to check.py for initial registration and run make catalogue.', '', '## Gaps', '', 'All three normalized CIEs and 57-byte LSDAs agree. Each object CFA', 'program is 72 bytes against 68 in the target. The difference consists', 'of four trailing padding bytes. Exact FDE identity remains open.', 'No additional parent, helper, GOT, data, panic-location or vtable credit.', 'Next compare the 0x23766d0 and 0x236f460 vector specializations to', 'identify the distinct nested row layouts.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['8af8171903cdbf9fee710ccdb16b7a0f74d66c2b10f3d72308d14228ace9ae4a  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '21279826899de4465fc7a049a8c068697f24579169fc6e62c016dcd77a57469b  build.sh', '7b5f80436d3e1f7627e15e054198717e1ca53f91f819d412715080223d5fb38a  bodies.bin', 'da61df37bbddb96abf721547c83b0c72a1490dc78e11a054835ae5ca3140d96e  comparison.json', '74dfca6adea6627b616cac0baaed3c0c58dc6f184bc400bc9a141de7de740632  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def get(root, words):
    funcs = []
    for obj in sorted((root/f"row{words}/objects").glob("*.rcgu.o")):
        data = obj.read_bytes()
        for name, code, ops in reader.Object(data).functions():
            if "L1Map" in name and "9split_off" in name:
                funcs.append((name, code, ops, data))
    f, = funcs
    return f


def frame(obj, sym, target):
    oi = unwind.Object(obj)
    r, = [oi.frame(sc, off) for names, sc, off, _ in oi.functions() if sym in names]
    status = unwind.cause(r, target)
    assert status in ("equal", "padding") and r["lsda"] == target["lsda"]
    assert unwind.cause(dict(r, range=r["range"]-1), target) == "range"
    return dict(status=status, source_cfa=r["cfa"].hex(), target_cfa=target["cfa"].hex(),
                cie=r["cie"].hex(), lsda=r["lsda"].hex(), personality=r["personality"])


def inspect(t, root):
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        rows = {r[0]: r for r in csv.reader(f, delimiter="\t") if not r[-1]}
    sources = {n: get(root, n) for n in (6, 4)}
    blob = sources[6][1] + sources[4][1]
    records = []
    for a, (words, parent, split, calc, part, vec, drop, cleanup) in CASES.items():
        assert t.fde[a] == a+1276 and rows[hex(a)][1:3] == [hex(a+1276), "1276"] and rows[hex(a)][3]
        caller = {i.address: i for i in MD.disasm(t.read(parent, t.fde[parent]-parent), parent)}
        call = caller[parent+64]
        assert call.mnemonic == "call" and call.op_str == hex(a)
        assert caller[parent+44].op_str == "rsi, 0x18"
        raw = t.read(a, 1276)
        sym, code, ops, obj = sources[words]
        mask = prior["fields"](ops)
        stats = compare(code, raw, mask)
        assert len(code) == len(raw) and stats["relocation_qualified"]
        wrong = sources[10-words]
        assert not compare(wrong[1], raw, prior["fields"](wrong[2]))["relocation_qualified"]
        assert not compare(code, t.read(0x3cecbf0, 1276), mask)["relocation_qualified"]
        dests = [split, calc, part, 0x64df498, 0x64df480, vec, drop, vec, drop, 0x64df508,
                 0x64df508, 0x617363, 0x6451d08, 0x64df6b8, 0x642fb90, 0x64df830,
                 0x64df498, cleanup, 0x63f0a50, 0x64df4c0]
        bound, fields, placed = [], set(), bytearray(code)
        kinds = [4, 4, 4, 9, 9, 4, 4, 4, 4, 9, 9, 2, 2, 9, 2, 9, 9, 4, 4, 9]
        for (q, kind, add, callee), dest, expected in zip(ops, dests, kinds, strict=True):
            assert kind == expected and add == -4 and code[q:q+4] == bytes(4)
            if kind == 4:
                assert code[q-1] == 0xe8 and (dest in t.fde or dest == 0x63f0a50)
            assert t.dest(a, dict(offset=q, addend=add)) == dest
            placed[q:q+4] = (dest-a-q+add).to_bytes(4, "little", signed=True)
            bound.append(dict(offset=q, symbol=callee, target=dest))
            fields.update(range(q, q+4))
        assert placed == raw and t.b.count(raw) == 1
        for j in range(1276):
            bad = bytearray(raw)
            bad[j] ^= 1
            assert compare(code, bad, mask)["relocation_qualified"] == (j in fields)
            if j in fields:
                q, = [op[0] for op in ops if op[0] <= j < op[0]+4]
                dest, = [r["target"] for r in bound if r["offset"] == q]
                assert a+q+4+int.from_bytes(bad[q:q+4], "little", signed=True) != dest
        records.append(dict(start=a, end=t.fde[a], stride=48+8*words, parent=parent,
                            caller_end=t.fde[parent], site=call.address, call=call.bytes.hex(),
                            source_offset=0 if words == 6 else 1276, source_body_sha256=sha(code),
                            symbol=sym, target_body_sha256=sha(raw), target_hex=raw.hex(),
                            relocations=mask, bindings=bound, comparison=stats,
                            unwind=frame(obj, sym, image.frame(a))))
    assert [b["offset"] for b, c in zip(records[1]["bindings"], records[2]["bindings"], strict=True)
            if b["target"] != c["target"]] == [523, 633, 798, 850, 1258]
    return blob, dict(target_sha256=reader.SHA, records=records)


def register(doc, files):
    assert HERE.parent == ITEMS
    source, ev = map(str, files)
    pins = {str(p): sha(b) for p, b in files.items()}
    existing = load()["windows"]
    windows = []
    for i, r in enumerate(doc["records"]):
        a, end = r["start"], r["end"]
        key = f"node115-residual-tracker-splits-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < end and w["end"] > a:
                assert w["id"] == key
        windows.append(dict(
            id=key, component="foundation", target="node115", start=a, end=end, evidence=ev,
            label=f"L1Map::split_off, {r['stride']}-byte rows ({a:#x})",
            boundary_basis="Complete FDE, decoded callers, STT_FUNC and checked unwind padding",
            source_kind="Rust 1.95.0 ThinLTO L1Map split, 16 probe units",
            source=dict(path=source, offset=r["source_offset"], length=end-a,
                        encoding="binary", body_sha256=r["source_body_sha256"]),
            target_body_sha256=r["target_body_sha256"],
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    upsert_windows(windows, shard="research/byte-windows/fp-foundation.json", evidence=pins)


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
