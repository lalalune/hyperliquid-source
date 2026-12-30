"""Compare the complete trailingStop pretty writer and preserve residuals."""
import argparse
import importlib.util
import json
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "arms", HERE.parent / "RE-005-i3912-tagged-order-arms/census.py")
arms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arms)
Image, SHA, digest, pc = arms.Image, arms.SHA, arms.digest, arms.pc
VA = 0x46d4190
WINDOW_PREFIX = "node115-aw-pretty-trailing-stop-"
WORDS = ["Action", "TrailingStopOrder", "type", "trailingStop"]
NAMES = ["TrailingStopOrderAction", "asset", "isBuy", "sz", "reduceOnly",
         "retracement", "px", "pct", "activationPx", "internal error: entered unreachable code"]
CALLS = {0x471ba50: "serialize_struct", 0x4713ba0: "serialize_key",
         0x46ef430: "digits", 0x46708b0: "format_escaped_str_contents",
         0x4598b80: "variant", 0x43bd910: "do_reserve_and_handle",
         0x4719120: "SerializeStruct$GT$3end", 0x5c54800: "syntax",
         0x1680e60: "panic", 0x1681da0: "panic_const_add_overflow",
         0x1681e40: "panic_const_sub_overflow"}
LOCATIONS = {0x6493ad0: (664, 42), 0x6493878: (2022, 9), 0x6493848: (2032, 9)}


def caller(im, start, target):
    if target:
        base, site, back = 0x36aef70, 0x36b1558, 95
        fields = (7, 27, 48, 69)
    else:
        sym, = [s for s in im.elf.get_section_by_name(".symtab").iter_symbols()
                if "to_vec_pretty" in s.name and s["st_size"]]
        base, back, fields = sym["st_value"], 102, (3, 24, 45, 66)
        code = im.body(base)
        site, = [base+i for i, v in enumerate(code[:-4]) if v == 232 and pc(code, base, i+1) == start]
    block = site-back
    assert base <= block and site+5 <= im.frames[base]["end"]
    raw = im.read(block, back+5)
    assert raw[back] == 232 and pc(raw, block, back+1) == start
    if target:
        assert raw[:4].hex() == "4883c708"
    labels = {}
    for k, word in zip(fields, WORDS, strict=True):
        dst = pc(raw, block, k)
        assert raw[k-3:k].hex() == "488d05" and im.read(dst, len(word)) == word.encode()
        end = k + (17 if target and k == 7 else 18)
        assert int.from_bytes(raw[end-4:end], "little") == len(word)
        labels[word] = hex(dst)
    return dict(frame=im.frames[base], site=hex(site), block=raw.hex(), labels=labels)


def decode(body):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = list(cs.disasm(body, 0))
    assert sum(i.size for i in code) == len(body)
    return code


def references(code):
    return [i.address+i.size-4 for i in code if "rip" in i.op_str
            or (i.mnemonic == "call" and i.op_str.startswith("0x"))]


def memcopy(im, slot):
    table = im.elf.get_section_by_name(".rela.dyn")
    rel, = [r for r in table.iter_relocations() if r["r_offset"] == slot]
    assert rel["r_info_type"] == 6 and not rel["r_addend"]
    assert im.elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == "memcpy"


def bindings(im, start, rows, target, expected=None):
    body = im.body(start)
    fields = references(decode(body))
    out, names, copy_slots = [], iter(NAMES), set()
    assert len(rows) == len(fields) == 61
    for idx, (r, k) in enumerate(zip(rows, fields, strict=True)):
        assert r["width"] == 4 and r["addend"] == -4
        if not target:
            assert k == r["offset"]
        dst = pc(body, start, k)
        row = dict(offset=k, destination=hex(dst))
        if r["kind"] == 2:
            assert body[k-3:k-1] == b"\x48\x8d"
            if dst in im.relative:
                path = im.read(im.relative[dst], int.from_bytes(im.read(dst+8, 8), "little"))
                line, col = arms.struct.unpack("<II", im.read(dst+16, 8))
                assert path.endswith(b"/src/ser.rs")
                if target:
                    assert (line, col) == LOCATIONS[dst]
                row.update(line=line, column=col, path_sha256=digest(path))
            else:
                name = next(names)
                assert im.read(dst, len(name)) == name.encode()
                row.update(literal=name)
        elif r["symbol"] == "memcpy":
            assert r["kind"] == 9 and (not target or dst == 0x64df508)
            copy_slots.add(dst)
            row.update(external="memcpy")
        else:
            if r["kind"] == 9:
                assert body[k-2:k].hex() == "ff15"
                dst = im.relative[dst]
            else:
                assert r["kind"] == 4 and body[k-1] == 232
            name = CALLS[dst] if target else expected[idx]["helper"]
            assert name in r["symbol"]
            row.update(helper=name, function=hex(dst), length=len(im.body(dst)),
                       sha256=digest(im.body(dst)), frame=im.frames[dst])
        out.append(row)
    assert next(names, None) is None
    slot, = copy_slots
    memcopy(im, slot)
    assert [r["offset"] for r in out if "external" in r] == [238, 992, 1354 if target else 1351]
    for load, site in ((992, 1032), (1354, 1384) if target else (1351, 1384)):
        assert body[load-3:load].hex() == "4c8b35" and body[site:site+3].hex() == "41ffd6"
    assert body[236:238].hex() == "ff15"
    return out


spec = importlib.util.spec_from_file_location(
    "epoch", HERE.parent / "RE-005-i3912-pretty-force-epoch/census.py")
epoch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(epoch)


def trace(target, source):
    """Check both full decodes. Record instruction changes without a byte mask."""
    left, right = decode(target), decode(source)
    assert len(left) == len(right) == 634
    # Pair the same blocks, skipping the two capacity preparations and the
    # moved spills. The differing instructions are checked below separately.
    def indices(insns, excluded):
        return [i for i in insns if i.address not in excluded]
    l = indices(left, {1080, 1083, 1135, 1140, 1358})
    r = indices(right, {1080, 1089, 1094, 1355, 2294})
    paired = dict(zip([i.address for i in l], [i.address for i in r], strict=True))
    paired.update({1080: 1080, 1092: 1089})
    branches = []
    for a, b in zip(l, r, strict=True):
        assert a.mnemonic == b.mnemonic
        if a.mnemonic.startswith("j"):
            dest, other = int(a.op_str, 16), int(b.op_str, 16)
            assert paired[dest] == other, (a.address, dest, b.address, other)
            branches.append([a.address, dest, b.address, other])
        elif references([a]):
            assert references([b]) and a.bytes[:-4] == b.bytes[:-4]
        else:
            assert a.bytes == b.bytes, (a.address, b.address)
    def differences(seq, offsets):
        return [[i.address, i.bytes.hex(), i.mnemonic, i.op_str] for i in seq if i.address in offsets]
    assert target[1080:1086].hex() == "498b374c39e6"
    assert source[1080:1083].hex() == "4d3927" and source[2294:2297].hex() == "4c89e6"
    assert target[1135:1145] == source[1089:1099] == bytes.fromhex("488b5c2418488b6c2410")
    assert target[1358:1360].hex() == "6690" and source[1355:1360].hex() == "0f1f440000"
    return dict(branches=branches, node=differences(left, {1080,1083,1135,1140,1358}),
                probe=differences(right, {1080,1089,1094,1355,2294}))


def rebuild(node, folder):
    im, start, symbol, raw, rows = epoch.candidate(folder / "ordinary", NAMES[0])
    target, linked = node.body(VA), im.body(start)
    assert len(target) == 2667 and len(linked) == len(raw) == 2670
    assert arms.compare(raw, linked, rows)["relocation_qualified"]
    left = bindings(node, VA, rows, True)
    right = bindings(im, start, rows, False, left)
    helpers = {}
    for t, s, r in zip(left, right, rows, strict=True):
        for key in ("helper", "external", "literal"):
            assert t.get(key) == s.get(key)
        if "helper" not in t:
            continue
        dst = t["function"]
        if dst in helpers:
            assert helpers[dst]["linked"] == s["function"]
            continue
        ref = dict(target=dst, helper=t["helper"], compiled_length=s["length"])
        info, = arms.helper_checks(folder, "ordinary", node, [ref], [r]).values()
        addr, orig = int(s["function"], 16), int(dst, 16)
        info["linked"] = s["function"]
        if s["frame"]["lsda"] is None and t["frame"]["lsda"] is None:
            info.update(source_unwind=im.unwind(addr), target_unwind=node.unwind(orig))
        if "relocations" in info:
            info["linked_diffs"] = arms.compare(im.body(addr), node.body(orig),
                info["relocations"])["non_relocation_difference_offsets"]
        helpers[dst] = info
    assert {int(x, 16) for x in helpers} == set(CALLS)
    control = Image(folder / "borrowed/tagged_arm_rmp")
    sym, = [s for s in control.elf.get_section_by_name(".symtab").iter_symbols()
            if NAMES[0] in s.name and "9serialize" in s.name and s["st_size"]]
    bad = control.body(sym["st_value"])
    assert len(bad) == sym["st_size"] == len(target)
    assert bad[1548:1551] != target[1548:1551]
    record = dict(start=VA, end=VA+len(target), target_frame=node.frames[VA], symbol=symbol,
                  target_body_sha256=digest(target), source_body_sha256=digest(raw),
                  linked_body=linked.hex(), target_unwind=node.unwind(VA), source_unwind=im.unwind(start),
                  source_frame=im.frames[start], object_relocations=rows, caller=caller(node, VA, True),
                  probe_caller=caller(im, start, False), target_operands=left, probe_operands=right,
                  helpers=helpers, diagnostic=trace(target, linked), control=dict(
                      sha256=digest(bad), length=len(bad), activation=bad[1548:1556].hex()))
    return raw, dict(target_sha256=SHA, records=[record])


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and len(blob) == 2670
    r, = doc["records"]
    target = node.body(VA)
    assert r["start"] == VA and r["end"] == VA + len(target) == 0x46d4bfb
    assert node.frames[VA] == r["target_frame"] and node.unwind(VA) == r["target_unwind"]
    assert r["source_frame"]["end"] - r["source_frame"]["start"] == len(blob)
    assert digest(blob) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"]
    assert r["caller"] == caller(node, VA, True)
    raw = bytes.fromhex(r["linked_body"])
    rows = r["object_relocations"]
    assert references(decode(raw)) == [x["offset"] for x in rows]
    assert arms.compare(blob, raw, rows)["relocation_qualified"]
    assert bindings(node, VA, rows, True) == r["target_operands"]
    info = trace(target, raw)
    assert info == r["diagnostic"]
    print("ELF", hex(VA), hex(VA + len(target)), "node", len(target), "probe", len(raw),
          "unmatched extent, no shared mask or aligned-byte credit")
    print(len(info["branches"]), "local branch destinations checked,", len(rows), "ELF operands")
    print("Residuals", info["node"], info["probe"])
    for k in ("cie", "fde_length", "lsda"):
        assert r["target_unwind"][k] == r["source_unwind"][k]
    cfi, src = [bytes.fromhex(r[k]["range_and_program"]) for k in ("target_unwind", "source_unwind")]
    assert cfi[4:] == src[4:] and int.from_bytes(src[:4], "little") == len(blob)
    print("CIE and CFI program equal, different PC ranges. No LSDA.")
    for key, h in r["helpers"].items():
        addr = int(key, 16)
        assert key == h["target"] and h["target_sha256"] == digest(node.body(addr))
        if "target_unwind" in h:
            assert h["target_unwind"] == node.unwind(addr)
        print("helper", key, h["compiled_length"], "vs", h["target_length"], "off-RELA differences",
              h.get("non_reloc_diffs", "unequal extents"), "linked",
              h.get("linked_diffs", "unequal extents"), "CFI",
              "open" if "source_unwind" not in h else h["source_unwind"] == h["target_unwind"])
    assert r["control"]["length"] == len(target)
    assert r["control"]["activation"] != target[1548:1556].hex()
    print("Borrowed option control", r["control"], "vs", target[1548:1556].hex())
    assert target[34:40].hex() == "41b806000000"
    assert target[834:849].hex() == "41807d0000742a498b4d104d8b4518"
    assert target[869:874].hex() == "4885c00f85" and pc(target, VA, 874) == VA+1686
    assert target[1548:1556].hex() == "31c0493b45387128"
    assert target[1583:1590].hex() == "c704306e756c6c"
    # x86 OF for signed 0 - tag (jno skips null).
    for word in (0, 1, (1<<63)-1, 1<<63, (1<<63)+1, (1<<64)-1):
        signed = int.from_bytes(word.to_bytes(8, "little"), "little", signed=True)
        assert (-signed > (1<<63)-1) == (word == 1<<63)
    for k in (34, 101, 253, 504, 583, 839, 872, 1080, 1135, 1358, 1554, 1586, 2291, 2661):
        damaged = bytearray(target)
        damaged[k] ^= 1
        try:
            trace(bytes(damaged), raw)
        except (AssertionError, KeyError, ValueError):
            continue
        raise AssertionError(f"missed corruption at {k}")
    for row in r["target_operands"]:
        off = row["offset"]
        for k in range(off, off + 4):
            changed = bytearray(target)
            changed[k] ^= 1
            assert pc(changed, VA, off) != int(row["destination"], 16)
    print("All 244 operand byte mutations changed their recorded destinations.")
    for src_body in (blob, blob[:-1], blob + b"\0"):
        try:
            arms.compare(src_body, target, [])
        except ValueError:
            continue
        raise AssertionError("accepted unequal extents")
    print("Six signed-overflow controls, fourteen instruction mutations and three length rejects passed.")


def build_delta(records, bodies_sha, census_sha):
    record, = records
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    window = dict(id=WINDOW_PREFIX+"46d4190", target="node115", component="action-wire",
                  label="Tagged pretty JSON TrailingStopOrderAction::serialize (0x46d4190)",
                  start=record["start"], end=record["end"], comparison_mode="extent-mismatch",
                  target_body_sha256=record["target_body_sha256"], evidence=evidence,
                  source=dict(path=source, encoding="binary", offset=0, length=2670,
                              body_sha256=record["source_body_sha256"]),
                  source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
                  boundary_basis="Complete node #115 .text FDE and complete unequal Rust ELF symbol. Opening pct quote capacity check and reserve differ. No aligned credit.")
    return dict(windows=[window], evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    print("RE-005 #3912", SHA, "Capstone", capstone.__version__)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if args.builds:
        a, b = args.builds
        assert a.resolve() != b.resolve()
        blob, doc = rebuild(node, a)
        assert (blob, doc) == rebuild(node, b)
        print("Two builds identical", len(blob), digest(blob))
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
