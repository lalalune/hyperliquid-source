"""RE-001 #3929, #115 PriorityRateTracker.gpc.gm pretty JSON placements."""
import csv
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
sys.path.insert(0, str(ITEMS/"RE-009-node115-abci-config-readers"))
import harness as h
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

# parent, key pair, map entry, reserve, begin_object location, decimal formatter
ROWS = {
    0x2baef20: (0x2baeb50, 0x60d26e, 0x2590810, 0x231e050, 0x644f200, 0x25fba40),
    0x3bf0420: (0x3bf00b0, 0x7bae4a, 0x4648c20, 0x43bd910, 0x64787e0, 0x46ef580),
}
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · PriorityRateTracker gpc writer', '', 'Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference f76d25817e. Static analysis only. No gate requested.', '', '## Evidence', '', 'All addresses are ELF VAs, ends exclusive. Both rows were empty-attribution', 'entries in RE-001-node115-fde-residual-ledger-s3. The family signature in', 'RE-001-node115-foundation-owner-evidence suggested fees or risk. The caller', 'and literals resolve this ambiguity.', '', '| Parent | Keys gpa,gpc | Call | Writer FDE | gm | Entry writer | Decimal |', '|---|---|---|---|---|---|---|', '| 0x2baeb50 | 0x60d26e | 0x2baec25 | 0x2baef20..0x2baf126 | 0x60d24e | 0x2590810 | 0x25fba40 |', '| 0x3bf00b0 | 0x7bae4a | 0x3bf0185 | 0x3bf0420..0x3bf0626 | 0x7bae2d | 0x4648c20 | 0x46ef580 |', '', 'The first parent is registered as PriorityRateTracker in fp-orderbook.', 'Both parents load adjacent three-byte keys at +0x58 and +0x7f and', 'pass their field at +0xa0 to this writer at +0xd5. Each writer begins', 'an object, passes the two-byte string gm and its value address to', 'serialize_entry, and finishes the object with indentation. Both entries', 'load one qword at +0x1c and call a 322-byte decimal formatter at +0x50.', 'The overflow locations are serde_json/src/ser.rs 2022:9 and 2032:9.', 'These observations support the gpc field and GossipPriorityParams', 'gm u64 model of RE-001-node115-p08-book-drop/harness/l/src/exch.rs.', 'Type spelling and the meaning of gm remain inferences. The bound', 'operands, caller slices, full target hex and frame programs are in', 'comparison.json. The check covers those direct edges only.', '', '## Implementation and comparison', '', "The MIT probe adapts RE-009-node115-abci-multisig-signers-json's", 'workspace and retains its extra serialization and reserve users to', 'keep the generic calls out of line. Only GossipPriorityParams is the', 'candidate. The surrounding types are probe inputs. Two independent', 'release builds yield one 518-byte STT_FUNC, stored once. Its two', 'in-lane placements have 476 and 479 raw equal bytes. Each matches', '474/474 outside eleven four-byte RELA fields, all with addend -4.', 'The comparator checks the gm literal, direct destinations, two panic', 'locations and three GOT slots, then places observed VA or slot minus', 'field VA minus four. Both reconstructed placements agree in full.', 'Addresses come from #115. Neither constitutes an independent link', 'prediction. CIE, CFA program and range agree, with no LSDA. The', 'census finds a third matching placement 0x547b120 outside this lane,', 'excluded from registration.', '', 'Flipping the low bit of each target byte rejects equality outside', 'the fields or against the placed result. Shortening the frame by', 'one fails the range check. Tests exercise decimal width transitions,', 'the high bit and u64::MAX. They test the model. The probe entry', 'helper measures 275 bytes against 258 in the node. No helper credit.', 'Reserve, panic and memcpy implementations, exact global placement,', 'other callers, data and vtable closure and whole-node identity remain', 'open. Next resolve the entry helper code generation difference.', '', '## Reproduce', '', 'From repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,', 'rustc 1.95.0 (59807616e), ThinLTO, 16 CGUs (2 for sig), overflow', 'checks, serde 1.0.229 and serde_json 1.0.154. Use cached locked', 'dependencies. Only independent Rust tests run.', '', '    set -eo pipefail', '    p=research/work-items/RE-001-node115-priority-gm', '    (cd "$p" && sha256sum -c MANIFEST.sha256)', '    bash "$p/build.sh" i69first', '    bash "$p/build.sh" i69second', '    python3 "$p/check.py" work/i69first work/i69second | diff -u "$p/offline.log" -', '    make verify catalogue-check', '', 'For initial registration append --register to the checker command', 'and run make catalogue. The registration uses vaults_registry_i3925', 'with the fp-orderbook shard. The checker reuses the object reader and', 'literal bindings of RE-009-node115-abci-config-readers.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['aafe1aaf618ef863e92ee412fcf5a51f3b3f1094e1348b86a6e9f8c92d140132  README.md', 'aa09576f505bf8b223ee532a4df07c57d5168df569ae72bf2491ccccb26afdbb  lib.rs', '7a3283ba87e432f081e9ce9101d588176cfe4ac3c401667bec63648e283a25aa  main.rs', 'e0761798e1ede4346b3f57f24cba28504e337b100aa851f6e3bfefeddc24fb45  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '9acbcad7c43c28ab89c80dd7d8848307d4dfbd1873cd9bc6050235378b84c689  comparison.json', 'b2c091fe58d277caa497539142375bd93e7bbf6698cbebdf4b5d819707479a87  bodies.bin', 'd57863c53b0cab8e281171d932833deb42aa9eb3fae724a0aaa663b8fb3112e5  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def extract(root):
    objects = sorted((root/"target/release/deps").glob("app-*.sig-*.rcgu.o"))
    fn, = h.functions(objects, "GossipPriorityParams")
    assert "9serialize" in fn.name and len(fn.body) == 518
    frames = []
    for path in objects:
        obj = unwind.Object(path.read_bytes())
        for names, section, offset, size in obj.functions():
            if fn.name in names:
                frames.append(obj.frame(section, offset))
    frame, = frames
    helper, = h.functions(objects, fn.fields[1]["symbol"])
    return fn, frame, helper


def inspect(node, image, root):
    fn, frame, helper = extract(root)
    hits = [r["start"] for r in h.census(node, fn)]
    assert hits == [*ROWS, 0x547b120]
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as src:
        scope = {r[0]: r[1:] for r in csv.reader(src, delimiter="\t") if not r[-1]}
    records = []
    for a, (parent, keys, entry, reserve, loc, decimal) in ROWS.items():
        raw = node.read(a, 518)
        target = image.frame(a)
        assert scope[hex(a)][:3] == [hex(a+518), "518", ""]
        assert target["range"] == 518 and target["lsda"] is None
        assert unwind.cause(frame, target) == "equal"
        assert unwind.cause(dict(frame, range=517), target) == "range"
        r = h.match(node, a, fn)
        assert r["consistent"] and r["bindings"][0]["literal"] == b"gm".hex()
        assert node.read(keys, 6) == b"gpagpc"
        caller = node.read(parent, image.frame(parent)["range"])
        ops = {i.address-parent: i for i in CS.disasm(caller, parent)}
        for offset, key in ((0x58, keys), (0x7f, keys+3)):
            op = ops[offset]
            assert op.mnemonic == "lea" and op.address+op.size+op.disp == key
            assert ops[offset+10].op_str == "edx, 3"
        assert ops[0x9d].op_str == "rdi, [rbx + 0xa0]"
        assert ops[0xd5].mnemonic == "call" and ops[0xd5].op_str == hex(a)
        assert image.frame(entry)["range"] == 258
        nested = node.read(entry, 258)
        assert nested[0x1c:0x1f] == bytes.fromhex("488b3b")
        call, = CS.disasm(nested[0x50:0x55], entry+0x50)
        assert call.mnemonic == "call" and call.op_str == hex(decimal)
        assert image.frame(decimal)["range"] == 322 and len(helper.body) != 258
        r.update(source_offset=0, parent=parent, parent_size=len(caller), caller_hex=caller[0x58:0xda].hex(),
                 call_site=parent+0xd5, keys=keys, entry_hex=nested[:0x55].hex(),
                 decimal=decimal, target_hex=raw.hex(), fde=target["fde"],
                 cfa=frame["cfa"].hex(), cie=frame["cie"].hex())
        gm = 0x60d24e if a == 0x2baef20 else 0x7bae2d
        refs = [gm, entry, 0x64df508, *([reserve]*4), loc, 0x64df520, loc-24, 0x64df848]
        placed = bytearray(fn.body)
        mask = set()
        for rel, b, dest in zip(fn.fields, r["bindings"], refs, strict=True):
            pos = rel["offset"]
            assert rel["addend"] == -4 and placed[pos:pos+4] == bytes(4)
            assert int(b.get("slot", b["node"]), 16) == dest
            placed[pos:pos+4] = struct.pack("<i", dest-a-pos-4)
            mask.update(range(pos, pos+4))
        assert placed == raw and len(mask) == 44
        assert r["bindings"][2]["node"] == "memcpy"
        for slot, expected in [(0x64df520, 0x1681da0), (0x64df848, 0x1681e40)]:
            assert node.pointers[slot] == expected
        r["locations"] = []
        for va, line in [(loc, 2022), (loc-24, 2032)]:
            _, n, l, col = struct.unpack("<QQII", node.read(va, 24))
            path = node.pointers[va]
            assert (l, col) == (line, 9) and node.read(path, n).endswith(b"serde_json/src/ser.rs")
            r["locations"].append(dict(address=va, path_va=path, length=n, line=l, column=col))
        for i in range(518):
            bad = bytearray(raw)
            bad[i] ^= 1
            assert h.byte_progress.compare(fn.body, bad, fn.relocations)["relocation_qualified"] == (i in mask)
            assert bad != placed
        records.append(r)
    return fn.body, dict(target_sha256=h.SHA256, records=records, census=hits,
                         probe_entry_size=len(helper.body), probe_entry_sha256=h.sha(helper.body))


def register(doc, files):
    assert HERE.parent == ITEMS
    src, ev = map(str, files)
    existing = load()["windows"]
    windows = []
    for i, r in enumerate(doc["records"]):
        a = r["start"]
        key = f"node115-gossip-priority-gm-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > a:
                assert w["id"] == key
        label = "PriorityRateTracker gpc pretty JSON writer of gm"
        if i:
            label += " [same compiled body as 0x2baef20, different bindings]"
        windows.append(dict(id=key, component="orderbook", target="node115",
                            start=a, end=r["end"], evidence=ev, label=label,
                            boundary_basis="Complete FDE, tracker caller, STT_FUNC and matching unwind",
                            source_kind="Rust 1.95.0 ThinLTO derived Serialize",
                            source=dict(path=src, offset=0, length=518, encoding="binary",
                                        body_sha256=r["source_body_sha256"]),
                            target_body_sha256=r["target_body_sha256"],
                            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    upsert_windows(windows, shard="research/byte-windows/fp-orderbook.json",
                   evidence={str(p): h.sha(b) for p, b in files.items()})


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])
    node = h.Node()
    image = unwind.Image(node.data, unwind.TARGET_NAMES)
    left, right = map(Path, sys.argv[1:3])
    assert left.resolve() != right.resolve()
    blob, doc = inspect(node, image, left)
    assert (blob, doc) == inspect(node, image, right)
    files = {HERE/"bodies.bin": blob, HERE/"comparison.json": h.dump(doc)}
    for path, data in files.items():
        if sys.argv[3:] == ["--write"]:
            path.write_bytes(data)
        assert path.read_bytes() == data
        print(h.sha(data), path.name)
    print("Linux x86-64 #115", h.SHA256)
    for r in doc["records"]:
        print(hex(r["start"]), hex(r["end"]), r["comparison"])
    print("Both builds agree. All byte mutations and shorter frames rejected.")
    print("serialize_entry", doc["probe_entry_size"], "vs 258, no helper credit")
    if sys.argv[3:] == ["--register"]:
        register(doc, files)
