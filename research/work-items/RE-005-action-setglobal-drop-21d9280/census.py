"""RE-005 #3912. Rebuild and place the SetGlobalAction cleanup from node #115."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
old = runpy.run_path(str(HERE.parent / "RE-005-action-hip3-drop-21d9490/census.py"))
R, U, OBJ, frames, image = (old[k] for k in ("R", "U", "OBJ", "frames", "image"))
WINDOW_PREFIX = "node115-aw-global-prices-drop-"
DROP, TREE, RING, NEXT = 0x21d9280, 0x2471fd0, 0x24fa670, 0x2440700
SIZE = 381


def callers():
    import capstone
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    out = {}
    for a, size in [(0x2076110, 6293), (0x2095900, 6409)]:
        b = image.body(a)
        assert len(b) == size
        sites, names = [], {}
        fields = {0x5e611a: "pxs", 0x5e611d: "externalPerpPxs", 0x5e612c: "usdtUsdcPx", 0x4596a0: "nativePx"}
        for ins in cs.disasm(b, a):
            if ins.mnemonic == "call" and ins.bytes[0] == 0xe8 and ins.operands[0].imm == DROP:
                sites.append(hex(ins.address))
            if ins.mnemonic == "lea" and "rip" in ins.op_str:
                d = ins.address + ins.size + ins.disp
                if d in fields:
                    assert image.at(d, len(fields[d])) == fields[d].encode()
                    names[hex(ins.address)] = [hex(d), fields[d]]
        assert len(sites) == 4 and {v[1] for v in names.values()} == set(fields.values())
        out[hex(a)] = dict(size=size, sha256=R.digest(b), calls=sites, names=names)
    hop = old["boxed_route"]()
    assert hop["slots"][24] == "0x21db17f" and hop["slots"].count("0x21db17f") == 1
    assert image.at(0x21db17f, 5).hex() == "488d7b08e8"
    out["boxed"] = dict(table=hop["table"], tag=25, site="0x21db183", sha256=hop["body_sha256"])
    return out


def collect(folder):
    objects = defaultdict(list)
    for path in sorted(folder.glob("*.rcgu.o")):
        if path.read_bytes()[:4] == b"\x7fELF":
            for name, raw, fields in R.read_object(path)[0]:
                objects[name].append((path, raw, fields))
    name, = [s for s in objects if "drop_in_place" in s and "global_cleanup..GlobalPrices$GT$17" in s]
    control, = [s for s in objects if "drop_in_place" in s and "set_global..SetGlobalAction$GT$17" in s]
    (_, ordinary, _), = objects[control]
    accepted = {}

    def visit(a, sym, parent):
        (unit, raw, ops), = objects[sym]
        assert len(raw) == len(image.body(a))
        accepted[a] = ((sym, raw, ops), parent)
        for q, (kind, dest) in ops:
            if a != NEXT and q["kind"] == 4 and dest != "_Unwind_Resume":
                assert kind == "symbol"
                # Follow the object graph by symbol, without assigning
                # helpers based on the operands we are trying to predict.
                short = R.short(dest)
                if "BTreeMap" in short:
                    target = TREE
                elif "VecDeque" in short:
                    target = RING
                else:
                    assert "dying_next" in short
                    target = NEXT
                if target not in accepted:
                    visit(target, dest, a)
                assert accepted[target][0][0] == dest

    visit(DROP, name, "reader calls")
    assert sorted(accepted) == [DROP, NEXT, TREE, RING]
    records, blob = R.records(image, accepted, b"")
    for row in records:
        a = row["start"]
        sym, raw, _ = accepted[a][0]
        path = objects[sym][0][0]
        (_, text, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(path.read_bytes()), {len(raw)})
                                        if r[0] == sym]
        assert raw == text
        target = image.body(a)
        row.update(cie=cie.hex(), cfi=cfi.hex(), lsda=(lsda or b"").hex(), target_body_sha256=R.digest(target),
                   comparison=R.compare(raw, target, row["relocations"]))
    return blob, dict(target_sha256=R.SHA, records=records, callers=callers(),
                      ordinary=dict(symbol=R.short(control), body=ordinary.hex()))


def predict(blob, rows):
    """Resolve the four references from the two readers without reading DROP operands."""
    import capstone
    from elftools.elf.elffile import ELFFile

    with R.NODE.open('rb') as stream:
        elf = ELFFile(stream)
        plt = elf.get_section_by_name('.rela.plt')
        syms = elf.get_section(plt['sh_link'])
        slot, = [r['r_offset'] for r in plt.iter_relocations() if r['r_info_type'] == 7
                 and syms.get_symbol(r['r_info_sym']).name == '_Unwind_Resume']
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    predictions = []
    for a in (0x2076110, 0x2095900):
        calls, indirect = defaultdict(list), defaultdict(list)
        for ins in cs.disasm(image.body(a), a):
            if ins.mnemonic != 'call':
                continue
            if ins.bytes[0] == 0xe8:
                calls[ins.operands[0].imm].append(ins.address)
            elif ins.bytes[:2] == b'\xff\x15':
                indirect[ins.address + ins.size + ins.disp].append(ins.address)

        unwind, = [t for t in calls if t not in image.ends and image.at(t, 2) == b'\xff\x25'
                   and image.operand(t, 2) == slot]
        result = {'_Unwind_Resume': unwind}
        alloc = set()
        for key in (TREE, RING):
            row = rows[key]
            off, n = row['source_offset'], row['end'] - key
            body = blob[off:off+n]
            candidates = [t for t in calls if image.ends.get(t) == t+n]
            match, = [t for t in candidates if R.compare(body, image.body(t), row['relocations'])['relocation_qualified']]
            assert len(calls[match]) == 2
            result[row['symbol']] = match
            print(hex(a), hex(match), 'via', *map(hex, calls[match]), 'of', *map(hex, candidates))
            for q, ref in zip(row['relocations'], row['refers'], strict=True):
                if ref == ['symbol', '_rjem_sdallocx']:
                    alloc.add(image.operand(match, q['offset']))
        got, = alloc
        assert got in indirect and len(indirect[got]) >= 2
        result['_rjem_sdallocx'] = got
        print(hex(a), 'allocator slot', hex(got), 'indirect calls', len(indirect[got]),
              'resume', hex(unwind), 'JUMP_SLOT', hex(slot))
        predictions.append(result)
    assert predictions[0] == predictions[1] and len(predictions[0]) == 4
    return predictions[0]


def link(raw, row, addresses):
    placed = bytearray(raw)
    for q, (kind, sym) in zip(row['relocations'], row['refers'], strict=True):
        off = q['offset']
        assert kind == 'symbol' and q['kind'] == (9 if sym == '_rjem_sdallocx' else 4)
        assert q['width'] == 4 and q['addend'] == -4 and placed[off:off+4] == bytes(4)
        struct.pack_into('<i', placed, off, addresses[sym] + q['addend'] - (DROP + off))
    return bytes(placed)


def verify(blob, doc):
    assert doc["target_sha256"] == R.SHA == R.digest(R.NODE.read_bytes())
    print("RE-005 #3912", R.SHA)
    assert doc["callers"] == callers()
    print("Reader and box sites", doc["callers"])
    ordinary = bytes.fromhex(doc["ordinary"]["body"])
    assert len(ordinary) == 399 and "SetGlobalAction" in doc["ordinary"]["symbol"]
    assert not U.same_text(ordinary, bytes(len(ordinary)), image.body(DROP))
    print("Derived-drop control rejected", len(ordinary), R.digest(ordinary))
    rows = {r["start"]: r for r in doc["records"]}
    assert list(rows) == [DROP, NEXT, TREE, RING] and rows[DROP]["source_offset"] == 0
    assert frames.get(DROP)["fde"] == 0x10dc198
    predicted = predict(blob, rows)
    placed = link(blob[:SIZE], rows[DROP], predicted)
    assert placed == image.body(DROP)
    for key in predicted:
        wrong = dict(predicted)
        wrong[key] += 1
        assert link(blob[:SIZE], rows[DROP], wrong) != placed
    print('Reader-predicted placement', SIZE, '/', SIZE, R.digest(placed), 'four wrong anchors rejected')
    dests = {DROP: {142: TREE, 153: RING, 293: 0x63f0a50, 377: 0x63f0a50},
             TREE: {102: NEXT, 151: NEXT}, RING: {}}
    for a, row in rows.items():
        target, off = image.body(a), row["source_offset"]
        raw = blob[off:off+len(target)]
        assert image.ends[a] == row["end"] and R.digest(raw) == row["source_body_sha256"]
        assert R.digest(target) == row["target_body_sha256"]
        rel = row["relocations"]
        c = R.compare(raw, target, rel)
        assert c == row["comparison"]
        print(hex(a), row["symbol"], len(raw), c["raw_equal_bytes"], "raw", c["equal_non_relocation_bytes"],
              "/", c["non_relocation_bytes"], "fixed", len(rel), "RELA")
        cie, cfi, lsda = [bytes.fromhex(row[k]) for k in ("cie", "cfi", "lsda")]
        f = frames.get(a)
        if a == NEXT:
            assert not c["relocation_qualified"] and cfi != f["code"]
            print("dying_next fixed differences", len(c["non_relocation_difference_offsets"]), "CFI differs")
            continue
        assert c["relocation_qualified"] and U.compare(f, frames.read, cie, cfi, lsda or None) == 0
        print("CIE and CFI agree, LSDA length", len(lsda))
        bound = {}
        for q, (kind, v) in zip(rel, row["refers"], strict=True):
            k = q["offset"]
            assert q["width"] == 4 and q["addend"] == -4 and kind == "symbol"
            d = image.operand(a, k)
            print(k, hex(d), v)
            if q["kind"] == 9:
                assert v == "_rjem_sdallocx" and d == 0x64df4a0 and image.pointers[d] == 0x635de30
            else:
                assert q["kind"] == 4 and v == ("_Unwind_Resume" if d == 0x63f0a50 else rows[d]["symbol"])
                bound[k] = d
        assert bound == dests[a]
        if a == DROP:
            assert len(lsda) == 28 and len(raw) == SIZE and len(rel) == 12
            assert c["raw_equal_bytes"] == 335 and c["non_relocation_bytes"] == 333
            for i in (0, 0x41, 0x55, 0x87, 0xc7, 376):
                bad = bytearray(target)
                bad[i] ^= 1
                assert not R.compare(raw, bad, rel)["relocation_qualified"]
            assert not U.same_text(raw[:-1], bytes(SIZE), target)
            swap = bytearray(target)
            swap[142:146] = struct.pack("<i", RING-DROP-146)
            assert R.compare(raw, swap, rel)["relocation_qualified"]
            assert DROP+146+struct.unpack_from("<i", swap, 142)[0] != dests[a][142]
    print("Six fixed flips, short extent and masked tree-to-ring substitution rejected")


def build_delta(records, bodies_sha, census_sha):
    r = records[0]
    path = HERE.relative_to(R.ROOT).as_posix()
    data, evidence = path + "/bodies.bin", path + "/census.json"
    assert r["start"] == DROP and r["comparison"]["relocation_qualified"]
    w = dict(id=WINDOW_PREFIX + "21d9280", label="SetGlobalAction price cleanup via tag 25 (0x21d9280)",
             target="node115", component="action-wire", start=DROP, end=DROP+SIZE,
             target_body_sha256=r["target_body_sha256"], evidence=evidence,
             source=dict(path=data, encoding="binary", offset=0, body_sha256=r["source_body_sha256"]),
             source_kind="first-party Rust cleanup model with explicit optional price capacity guard",
             boundary_basis="Node #115 whole FDE 0x10dc198, CIE, CFI and LSDA checked. Eight calls from two four-field readers and recursive Action tag 25. Both direct map helpers qualify, dying_next differs.",
             relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={data: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("assertions required")
    body, meta = HERE / "bodies.bin", HERE / "census.json"
    if args.builds:
        a, b = args.builds
        assert a.resolve() != b.resolve()
        blob, doc = collect(a)
        assert (blob, doc) == collect(b)
        if args.write:
            body.write_bytes(blob)
            meta.write_text(json.dumps(doc, indent=1)+"\n", encoding="utf-8")
        assert (blob, doc) == (body.read_bytes(), json.loads(meta.read_text(encoding="utf-8")))
    verify(body.read_bytes(), json.loads(meta.read_text(encoding="utf-8")))
