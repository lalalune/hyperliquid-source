"""RE-005 #3912. Compare the SendToEvmWithData arm and its field writers statically."""
import argparse
import json
import runpy
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
arms = runpy.run_path(str(HERE.parent / "RE-005-i3912-tagged-order-arms/census.py"))
functions = runpy.run_path(str(HERE.parent / "RE-010-node115-abstraction-field-writer/verify.py"))["functions"]
Image, SHA, digest, pc, compare = (arms[k] for k in ("Image", "SHA", "digest", "pc", "compare"))
ARM, CHAIN = 0x240f270, 0x2674b80
RECIPIENT, ENCODING, ID, GAS, DATA, NONCE = 0x24586c0, 0x2458f40, 0x24585c0, 0x2459290, 0x245b4b0, 0x2459630
SIZES = {ARM: 1198, RECIPIENT: 120, ENCODING: 560, ID: 243, GAS: 243, DATA: 190, NONCE: 133, CHAIN: 689}
NEW = {ARM: "SendToEvmWithData owned arm", DATA: "rmp-serde data field for SendToEvmWithData"}
RESERVE, STR, UINT = 0x231e050, 0x25e8bf0, 0x25e9f10
GROW = 0x231dc90
SIZES.update({RESERVE: 142, GROW: 233})
GOT = {0x64df498: ("handle_error", 0x141e264), 0x64df580: ("_rjem_rallocx", 0x635a790),
       0x64df588: ("_rjem_realloc", 0x635a7a0), 0x64df590: ("_rjem_mallocx", 0x63577f0),
       0x64df480: ("_rjem_malloc", 0x6355830)}
BORROW, WRAP, RESUME = 0x24580c0, 0x226b6b0, 0x63f0a50
SIZES.update({BORROW: 107, WRAP: 348})
GOT[0x64df4a0] = ("_rjem_sdallocx", 0x635de30)
DEST = {
    BORROW: {17: 0x45a158, 39: 0x25e8750, 58: 0x5f174d, 76: WRAP},
    WRAP: {75: 0x2a315b0, 96: 0x25e8750, 160: 0x25e8220, 220: 0x64df4a0,
           240: 0x2a315b0, 263: 0x64df4a0, 287: 0x5e90a1, 336: 0x64df4a0, 344: RESUME},
    RESERVE: {19: 0x64df498, 96: GROW, 138: 0x64df498},
    GROW: {111: 0x64df580, 125: 0x64df588, 168: 0x64df590, 179: 0x64df480},
    ARM: {109: STR, 133: STR, 201: 0x455050, 337: 0x2631340, 413: 0x455a90, 436: CHAIN,
          533: STR, 557: 0x5ed332, 570: STR, 596: STR, 620: 0x5ed3df, 633: STR, 659: STR,
          684: 0x5ed61a, 700: RECIPIENT, 728: ENCODING, 756: ID, 780: GAS, 801: DATA,
          821: 0x5ed1a3, 837: NONCE, **dict.fromkeys((945, 981, 1017, 1060, 1105, 1145, 1181), RESERVE)},
    RECIPIENT: {47: STR, 67: STR},
    ENCODING: dict.fromkeys((274, 329, 383, 434, 486, 537), RESERVE),
    ID: {60: 0x5ed63d, 99: UINT, 172: RESERVE, 221: RESERVE},
    GAS: {94: UINT, 169: RESERVE, 220: RESERVE},
    DATA: {68: 0x5f174d, 86: 0x22781c0, 119: RESERVE, 167: RESERVE},
    NONCE: {46: STR, 68: UINT},
    CHAIN: {13: 0x5f2960, **dict.fromkeys((327, 375, 424, 472, 521, 569, 618, 666), RESERVE)},
}
CALLS = {GROW: "finish_grow", CHAIN: "ChainKind", STR: "write_str", UINT: "write_uint", RESERVE: "do_reserve_and_handle",
         0x2631340: "serialize_uint", 0x22781c0: "serialize_newtype_struct",
         **dict.fromkeys((RECIPIENT, ENCODING, ID, GAS, DATA, NONCE), "SerializeStruct$GT$15serialize_field")}
CALLS.update({WRAP: "serialize_newtype_struct", 0x2a315b0: "prefixed",
              0x25e8750: "write_str", 0x25e8220: "write_bin"})
TABLES = {0x5f2960: [26, 213, 91, 152]}
TEXT = {0x45a158: "data", 0x5e90a1: "expected tuple", 0x455050: "signatureChainId", 0x455a90: "hyperliquidChain", 0x5ed332: "amount",
        0x5ed3df: "sourceDex", 0x5ed61a: "destinationRecipient", 0x5ed63d: "destinationChainId",
        0x5f174d: "Unvalidated", 0x5ed1a3: "nonce"}
WORDS = ["Action", "SendToEvmWithData", "type", "sendToEvmWithData"]


def caller(node):
    dispatcher, site, va = 0x2bcbbf0, 0x2bcc41e, ARM
    assert node.frames[dispatcher]["end"] >= site+5
    block = node.read(site-101, 106)
    assert block[:4].hex() == "4883c608" and block[101] == 0xe8 and pc(block, site-101, 102) == va
    literals = {}
    for i, word in enumerate(WORDS):
        k = 4 + i*21
        assert block[k:k+3].hex() == "488d05"
        dst = pc(block, site-101, k+3)
        assert node.read(dst, len(word)) == word.encode()
        assert int.from_bytes(block[k+17:k+21], "little") == len(word)
        literals[word] = hex(dst)
    parent = node.body(0x240eef0)
    assert len(parent) == 890 and parent[808] == 0xe8 and pc(parent, 0x240eef0, 809) == BORROW
    return dict(borrowed_site=hex(0x240f218), borrowed_raw=parent[798:813].hex(), dispatcher=hex(dispatcher), site=hex(site), raw=block.hex(), literals=literals)


def bindings(im, start, va, rows, local=None):
    code = im.body(start)
    assert [r["offset"] for r in rows] == list(DEST[va])
    out = []
    for r in rows:
        k = r["offset"]
        expected = DEST[va][k]
        dst = pc(code, start, k)
        if local is None:
            assert dst == expected
        assert (r["width"], r["addend"]) == (4, -4)
        entry = dict(offset=k, destination=hex(dst))
        if expected in CALLS:
            assert code[k-1] == (0xe9 if expected in (0x22781c0, WRAP) else 0xe8) and r["kind"] == 4 and CALLS[expected] in r["symbol"]
            if local is not None:
                assert local[r["symbol"]] == dst
            entry.update(length=len(im.body(dst)), sha256=digest(im.body(dst)))
        elif expected == RESUME:
            assert code[k-1] == 0xe8 and r["kind"] == 4 and r["symbol"] == "_Unwind_Resume"
            stub = im.read(dst, 6)
            assert stub[:2] == b"\xff\x25"
            slot = pc(stub, dst, 2)
            rels = im.elf.get_section_by_name(".rela.plt")
            syms = im.elf.get_section(rels["sh_link"])
            jump, = [x for x in rels.iter_relocations() if x["r_offset"] == slot]
            assert jump["r_info_type"] == 7 and syms.get_symbol(jump["r_info_sym"]).name == r["symbol"]
            entry.update(jump_slot=hex(slot), import_name=r["symbol"])
        elif expected in GOT:
            fn, addr = GOT[expected]
            assert r["kind"] == 9 and code[k-2:k] == bytes.fromhex("ff15")
            assert r["symbol"].endswith(fn)
            assert im.relative[dst] == (addr if local is None else local[r["symbol"]])
            entry.update(pointee=hex(im.relative[dst]))
        elif expected in TEXT:
            text = TEXT[expected]
            assert r["kind"] == 2 and r["const"].startswith(text) and im.read(dst, len(text)) == text.encode()
            entry.update(literal=text)
        else:
            offsets = [dst + x - start for x in struct.unpack("<%di" % len(TABLES[expected]), im.read(dst, 4*len(TABLES[expected])))]
            assert r["kind"] == 2 and offsets == TABLES[expected] == r["const"]
            assert all(0 <= x < len(code) for x in offsets)
            entry.update(cases=offsets)
        out.append(entry)
    return out


def objects(path):
    return [item for obj in sorted(path.glob("*.rcgu.o"))
            for item in functions(obj)]


def unwind(im, start, va):
    if va != WRAP:
        return im.unwind(start)
    frame = im.frames[start]
    c, f = frame["cie"], frame["fde"]
    cie = im.read(c, 32)
    fde = im.read(f, 4 + int.from_bytes(im.read(f, 4), "little"))
    assert cie[:4] == bytes.fromhex("1c000000") and cie[9:14] == b"zPLR\0"
    assert cie[18] == 0x9b and cie[23:25] == b"\x1b\x1b"
    slot = pc(cie, c, 19) - 4
    fn = im.relative[slot]
    assert len(im.body(fn)) == 1439
    assert pc(fde, f, 8)-4 == start and f+4-int.from_bytes(fde[4:8], "little") == c
    assert int.from_bytes(fde[12:16], "little") == SIZES[WRAP] and fde[16] == 4
    assert pc(fde, f, 17)-4 == frame["lsda"]
    lsda = im.read(frame["lsda"], 18)
    assert lsda.hex() == "ffff010e00590000590bbc020064f8010000"
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), frame=frame,
                personality_slot=slot, personality=fn, personality_sha256=digest(im.body(fn)))


def compare_unwind(target, local, va):
    if va != WRAP:
        assert target == local
        return
    c, d = (bytes.fromhex(x["cie"]) for x in (target, local))
    assert c[:19]+c[23:] == d[:19]+d[23:]
    f, g = (bytes.fromhex(x["fde"]) for x in (target, local))
    assert f[12:17] == g[12:17] and f[21:]+bytes(4) == g[21:]
    assert target["lsda"] == local["lsda"]


def rebuild(node, folder):
    im = Image(folder / "full/send_evm")
    syms = {s.name: s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_size"]}
    built = objects(folder / "full")
    marker = "SendToEvmWithDataAction$GT$6encode"
    (control, bad, edges), = [x for x in objects(folder / "short") if marker in x[0]]
    assert len(bad) == 1186 and not any(x["const"] == b"destinationRecipient" for x in edges)
    (parent, _, sites), = [x for x in built if marker in x[0]]
    # The two 243-byte functions must come from their own call sites.
    required = {ARM: parent}
    for edge in sites:
        dst = DEST[ARM][edge["offset"]]
        if dst in SIZES:
            required[dst] = edge["symbol"]
    (reserve,) = [x for x in built if x[0] == required[RESERVE]]
    required[GROW], = [r["symbol"] for r in reserve[2] if r["offset"] == 96]
    (borrowed, alternate, edges), = [x for x in built if "SendToEvmWithDataAction$GT$9serialize" in x[0]]
    assert len(alternate) == 1686
    required[BORROW], = [x["symbol"] for x in edges if x["offset"] == 1538]
    origin = syms[borrowed]
    assert pc(im.body(origin), origin, 1538) == syms[required[BORROW]]
    (_, _, edges), = [x for x in built if x[0] == required[BORROW]]
    required[WRAP], = [x["symbol"] for x in edges if x["offset"] == 76]
    assert len(set(required.values())) == len(SIZES)
    (wrapper, _, refs), = [x for x in built if "6tagged" in x[0] and
                           any(y["symbol"] == parent for y in x[2])]
    start = syms[wrapper]
    code = im.body(start)
    for word, rel in zip(WORDS, refs[:-1], strict=True):
        lit = pc(code, start, rel["offset"])
        assert rel["const"] == word.encode() == im.read(lit, len(word))
    assert refs[-1]["symbol"] == parent and pc(code, start, refs[-1]["offset"]) == syms[parent]
    blob, records = b"", []
    for va, n in SIZES.items():
        (sym, body, rows), = [x for x in built if x[0] == required[va]]
        start = syms[sym]
        for row in rows:
            if isinstance(row["const"], bytes):
                row["const"] = row["const"].decode()
        target = node.body(va)
        assert len(target) == len(body) == n
        assert compare(im.body(start), target, rows)["relocation_qualified"]
        local, original = unwind(im, start, va), unwind(node, va, va)
        compare_unwind(original, local, va)
        records.append(dict(start=va, end=va+n, symbol=sym, local_start=start,
                            target_fde=hex(node.frames[va]["fde"]), unwind=original, compiled_unwind=local,
                            source_offset=len(blob), source_body_sha256=digest(body),
                            target_body_sha256=digest(target), comparison=compare(body, target, rows),
                            bindings=bindings(node, va, va, rows), compiled=bindings(im, start, va, rows, syms),
                            relocations=rows))
        blob += body
    other = next(x for x in records if x["start"] == DATA)["relocations"][1]["symbol"]
    (_, twin, twin_rows), = [x for x in built if x[0] == other]
    assert compare(twin, node.body(WRAP), twin_rows)["non_relocation_difference_offsets"] == [57]
    return blob, dict(borrowed_parent=dict(symbol=borrowed, size=len(alternate), operand=1538,
                                           sha256=digest(alternate)), owned_control=twin.hex(), target_sha256=SHA, records=records, caller=caller(node),
                      wrapper=dict(symbol=wrapper, words=WORDS, operand=refs[-1]["offset"]),
                      control=dict(symbol=control, body=bad.hex(), sha256=digest(bad)))


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and doc["caller"] == caller(node)
    assert doc["wrapper"]["words"] == WORDS
    records = doc["records"]
    assert [r["start"] for r in records] == list(SIZES) and len(blob) == sum(SIZES.values())
    bad = bytes.fromhex(doc["control"]["body"])
    assert len(bad) == 1186 != len(node.body(ARM)) and digest(bad) == doc["control"]["sha256"]
    print("Short sibling control", len(bad), "vs", SIZES[ARM], digest(bad))
    wrong = bytes.fromhex(doc["owned_control"])
    wrapper = next(x for x in records if x["start"] == WRAP)
    assert compare(wrong, node.body(WRAP), wrapper["relocations"])["non_relocation_difference_offsets"] == [57]
    print("Owned newtype fails borrowed wrapper at +57, local borrowed parent", doc["borrowed_parent"]["size"], "vs 890")
    linked = {r["start"]: r["local_start"] for r in records}
    symbols = {r["start"]: r["symbol"] for r in records}
    pos = 0
    for r in records:
        va = r["start"]
        n = SIZES[va]
        raw, target = blob[pos:pos+n], node.body(va)
        assert len(target) == n and r["end"] == va+n and r["source_offset"] == pos
        pos += n
        assert r["target_fde"] == hex(node.frames[va]["fde"]) and unwind(node, va, va) == r["unwind"]
        compare_unwind(r["unwind"], r["compiled_unwind"], va)
        assert r["source_body_sha256"] == digest(raw) and r["target_body_sha256"] == digest(target)
        rows = r["relocations"]
        assert r["bindings"] == bindings(node, va, va, rows)
        placed = bytearray(raw)
        mask = {}
        for row, local in zip(rows, r["compiled"], strict=True):
            k = row["offset"]
            dst = DEST[va][k]
            assert k == local["offset"]
            if dst in CALLS:
                assert linked.setdefault(dst, int(local["destination"], 16)) == int(local["destination"], 16)
                assert symbols.setdefault(dst, row["symbol"]) == row["symbol"]
                if dst in SIZES:
                    assert local["length"] == SIZES[dst]
            elif dst == RESUME:
                assert local["import_name"] == "_Unwind_Resume"
            elif dst in GOT:
                assert int(local["pointee"], 16) > 0
            elif dst in TEXT:
                assert local["literal"] == TEXT[dst]
            else:
                assert local["cases"] == TABLES[dst]
            assert raw[k:k+4] == bytes(4)
            struct.pack_into("<i", placed, k, dst-va-k-4)
            mask.update({j: k for j in range(k, k+4)})
        assert placed == target
        result = compare(raw, target, rows)
        assert result == r["comparison"] and result["relocation_qualified"]
        for i in range(n):
            bad = bytearray(target)
            bad[i] ^= 1
            assert compare(raw, bad, rows)["relocation_qualified"] == (i in mask)
            if i in mask:
                assert pc(bad, va, mask[i]) != DEST[va][mask[i]]
        for bad in (raw[:-1], raw+b"\0"):
            try:
                compare(bad, target, rows)
            except ValueError:
                continue
            raise AssertionError("extent mutation accepted")
        print(hex(va), r["target_fde"], result["raw_equal_bytes"], "/", n,
              "raw,", n-len(mask), "fixed,", len(rows), "fields, CFI equal",
              "(prior)" if va not in NEW else "(candidate)")
    # The same lengths alone cannot distinguish these key writers.
    assert len(node.body(ID)) == len(node.body(GAS)) and node.body(ID) != node.body(GAS)
    swapped = bytearray(node.body(ARM))
    for off, dst in ((756, GAS), (780, ID)):
        struct.pack_into("<i", swapped, off, dst-ARM-off-4)
    assert compare(blob[:SIZES[ARM]], swapped, records[0]["relocations"])["relocation_qualified"]
    assert all(pc(swapped, ARM, k) != DEST[ARM][k] for k in (756, 780))
    assert node.body(DATA)[53:57] == b"data"
    print("Checked dispatch, chain table, six field edges, swapped chain ID and gas, extent and bit controls")
    for slot, (name, va) in GOT.items():
        print(hex(slot), name, hex(va))
    for dst in sorted(set(linked)-set(SIZES)):
        local = next(x for r in records for x in r["compiled"] if int(x["destination"], 16) == linked[dst])
        print(hex(dst), CALLS[dst], "local", local["length"], "target", len(node.body(dst)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("assertions required")
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    print("RE-005 #3912", SHA)
    if args.builds:
        a, b = args.builds
        assert a.resolve() != b.resolve()
        blob, doc = rebuild(node, a)
        assert (blob, doc) == rebuild(node, b)
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
