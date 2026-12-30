"""Static #115 comparison of validator and ABCI vote MessagePack serializers."""
import argparse
import importlib.util
import json
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "arms", HERE.parent / "RE-005-i3912-tagged-order-arms/census.py")
arms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arms)
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare
WINDOW_PREFIX = "node115-aw-validator-vote-rmp-"
FIELDS = "node_ip name description unjailed disable_delegations commission_bps signer"
# Complete FDE, derived type, verified direct caller and call, PC32 data in operand order.
SPECS = {
    0x4226b30: (630, "CValidatorProfile", 0x44b3e20, 0x44b4114,
                "node_ip Ip name description delegations_disabled commission_bps"),
    0x4227790: (1124, "CValidatorProfile", 0x44b2ac0, 0x44b2d82, "delegations_disabled commission_bps"),
    0x422fee0: (250, "NodeIp", 0x4126c70, 0x4126cab, ""),
    0x44b2ac0: (1579, "CValidatorAction", 0x4128ba0, 0x4128bd2, FIELDS + " unjailed"),
    0x44b3e20: (976, "CValidatorAction", 0x4128200, 0x4128232,
                "changeProfile register unregister " + FIELDS + " profile unjailed initial_wei"),
    0x44c4cb0: (831, "VoteAbciDigestAction", 0x36b3f80, 0x36b663d, ""),
    0x46d7060: (203, "TestnetReassessFeesAction", 0x36b3f80, 0x36b50a6, ""),
}
MODES = {0x44c4cb0: "original", 0x46d7060: "flat"}
CALLS = {
    0x4309320: "serialize_field", 0x4309430: "serialize_field", 0x466f3b0: "Ipv4Addr",
    0x4199740: "serialize_bool", 0x4199640: "serialize_bool",
    0x466f920: "Ipv4Addr", 0x4226b30: "CValidatorProfile", 0x4227790: "CValidatorProfile",
    0x46e1690: "Signature", 0x41c6610: "write_str", 0x3d51450: "write_uint",
    **{va: arms.CALLS[va] for va in (0x43bd910, 0x41c6110, 0x3d517e0, 0x3d4f6d0,
                                    0x3d50270, 0x2eabb50)},
    **dict.fromkeys((0x4126c70, 0x4125d60, 0x4128710, 0x4126e30, 0x4126270, 0x4125f40,
                     0x4128e80, 0x4126580, 0x4125c30, 0x4126f10, 0x4126b30, 0x4125ad0),
                    "serialize_field"),
}
# Reuse the tagged packet's ELF, operand and direct helper checks with this packet's map.
arms.SPECS = dict(SPECS)
arms.SPECS[0x44c4cb0] = ("VoteAbciDigest", "voteAbciDigest", 0x36b65d8, "")
arms.SPECS[0x46d7060] = ("ReassessFees", "reassessFees", 0x36b5045, "")
arms.CALLS = CALLS


def caller(node, va):
    _, _, parent, site, _ = SPECS[va]
    code = node.body(parent)
    i = site - parent
    assert 0 <= i <= len(code)-5 and code[i] == 0xe8 and pc(code, parent, i+1) == va
    result = dict(parent=hex(parent), site=hex(site), call=code[i:i+5].hex())
    if parent == 0x36b3f80:
        variant, tag, base, _ = arms.SPECS[va]
        block = node.read(base, site+5-base)
        pos = 0 if va == 0x46d7060 else 4
        if pos:
            assert block[:4] == bytes.fromhex("4883c608")
        literals = {}
        for word in ("Action", variant, "type", tag):
            assert block[pos:pos+3] == bytes.fromhex("488d05")
            dest = pc(block, base, pos+3)
            assert node.read(dest, len(word)) == word.encode()
            assert int.from_bytes(block[pos+17:pos+21], "little") == len(word)
            literals[word] = hex(dest)
            pos += 21
        result.update(literals=literals, block_hex=block.hex())
    return result


def candidate(folder, image, sym):
    section = ".text." + sym.name
    obj, = [ELFFile(BytesIO(o.read_bytes())) for o in folder.glob("tagged_arm_rmp.tagged_arm_rmp.*.rcgu.o")
            if (section + "\0").encode() in o.read_bytes()]
    raw = obj.get_section_by_name(section).data()
    assert len(raw) == sym["st_size"] == len(image.body(sym["st_value"]))
    tab = obj.get_section_by_name(".rela" + section)
    symbols = obj.get_section(tab["sh_link"])
    rows = []
    for r in tab.iter_relocations():
        ref = symbols.get_symbol(r["r_info_sym"])
        label = ref.name or obj.get_section(ref["st_shndx"]).name
        rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                         addend=r["r_addend"], symbol=label))
    return raw, rows


def symbols(image, name):
    return [s for s in image.elf.get_section_by_name(".symtab").iter_symbols()
            if name + "$GT$9serialize" in s.name and s["st_size"]]


def rebuild(node, folder):
    records, blob = [], bytearray()
    images = {m: Image(folder / m / "tagged_arm_rmp") for m in ("profile", "shared", "original", "flat")}
    for va, (size, name, *_) in SPECS.items():
        mode = MODES.get(va, "profile")
        image = images[mode]
        sym, = [s for s in symbols(image, name) if s["st_size"] == size]
        start = sym["st_value"]
        raw, rows = candidate(folder / mode, image, sym)
        target = node.body(va)
        assert len(target) == len(raw) == size
        metrics = compare(raw, target, rows)
        assert metrics["relocation_qualified"] and compare(image.body(start), target, rows)["relocation_qualified"]
        assert node.unwind(va) == image.unwind(start)
        refs = arms.bindings(node, va, rows, image, start)
        helpers = arms.helper_checks(folder, mode, node, refs, rows)
        records.append(dict(start=va, end=va+size, name=name, profile=mode, symbol=sym.name,
                            source_offset=len(blob), source_body_sha256=digest(raw),
                            target_body_sha256=digest(target), target_fde=hex(node.frames[va]["fde"]),
                            caller=caller(node, va), unwind=node.unwind(va), relocations=rows,
                            bindings=refs, comparison=metrics, helpers=helpers))
        blob.extend(raw)
    control = {mode: {name: sorted(s["st_size"] for s in symbols(image, name))
                      for name in ("NodeIp", "VoteAbciDigestAction", "TestnetReassessFeesAction",
                                   "CValidatorAction", "CValidatorProfile", "Ipv4Addr")}
               for mode, image in images.items()}
    assert 1124 not in control["shared"]["CValidatorProfile"]
    assert 630 not in control["original"]["CValidatorProfile"]
    assert 831 not in control["profile"]["VoteAbciDigestAction"]
    assert 203 not in control["profile"]["TestnetReassessFeesAction"]
    return bytes(blob), dict(target_sha256=SHA, records=records, variants=control)


# The same unlinked bytes occur in prior comparisons. Require a positive match
# for the distinguishing compiled helper and reject the other call graph.
PEERS = {
    0x422fee0: ([0x26a7700], [82]),
    0x44b2ac0: ([0x28bf450, 0x5384ee0], [707]),
    0x44b3e20: ([0x28c0310], [757, 223]),
    0x44c4cb0: ([0x29aba80, 0x5924fd0], [106]),
}


def distinguish(node, records):
    by_va = {r["start"]: r for r in records}
    for start, (peers, path) in PEERS.items():
        for peer in peers:
            a, b = start, peer
            for k in path:
                record = by_va[a]
                left, right = node.body(a), node.body(b)
                assert compare(left, right, record["relocations"])["relocation_qualified"]
                assert left[k-1] == right[k-1] == 0xe8
                a, b = pc(left, a, k), pc(right, b, k)
                row, = [r for r in record["relocations"] if r["offset"] == k]
                helper = record["helpers"][row["symbol"].removeprefix(".text.")]
                assert helper["target"] == hex(a) and not helper["non_reloc_diffs"]
                assert helper["compiled_length"] == len(node.body(a))
            assert len(node.body(a)) != len(node.body(b))
            print(f"{start:#x} vs {peer:#x} via {path}: compiled helper agrees at "
                  f"{a:#x} ({len(node.body(a))} B), rejects {b:#x} ({len(node.body(b))} B)")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        # Retain the comparison but do not duplicate an existing node115-dcopy window.
        if va in {0x422fee0, 0x44b2ac0, 0x44b3e20, 0x44c4cb0}:
            continue
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"rmp {r['name']}::serialize ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party Rust rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete #115 .text FDE, equal symbol extent and CFI, no LSDA. Distinct helper paths checked in offline.log.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA
    assert [r["start"] for r in doc["records"]] == list(SPECS)
    pos = 0
    gaps = set()
    for r in doc["records"]:
        va = r["start"]
        size, name, *_ = SPECS[va]
        assert name == r["name"] and r["profile"] == MODES.get(va, "profile")
        assert r["source_offset"] == pos and r["end"] == va + size
        raw = blob[pos:pos+size]
        pos += size
        target = node.body(va)
        assert len(target) == size and hex(node.frames[va]["fde"]) == r["target_fde"]
        assert digest(raw) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"]
        assert node.unwind(va) == r["unwind"] and caller(node, va) == r["caller"]
        rows = r["relocations"]
        refs = arms.bindings(node, va, rows)
        assert refs == [{k: v for k, v in x.items() if k != "compiled_length"} for x in r["bindings"]]
        metrics = compare(raw, target, rows)
        assert metrics == r["comparison"] and metrics["relocation_qualified"]
        for h in r["helpers"].values():
            addr = int(h["target"], 16)
            addr = node.relative.get(addr, addr)
            assert digest(node.body(addr)) == h["target_sha256"]
            if h["compiled_length"] != h["target_length"]:
                gaps.add((hex(addr), h["compiled_length"], h["target_length"]))
            else:
                assert not h["non_reloc_diffs"]
        mask = {r["offset"] + i for r in rows for i in range(4)}
        for i in range(size):
            if i in mask:
                continue
            damaged = bytearray(raw)
            damaged[i] ^= 1
            assert not compare(damaged, target, rows)["relocation_qualified"]
        for ref in refs:
            k = ref["offset"]
            damaged = bytearray(target)
            damaged[k] ^= 1
            assert compare(raw, damaged, rows)["relocation_qualified"]
            assert pc(damaged, va, k) != int(ref["target"], 16)
        try:
            compare(raw[:-1], target, rows)
        except ValueError:
            pass
        else:
            raise AssertionError("short extent accepted")
        print(f"{name} {va:#x} {metrics['raw_equal_bytes']}/{size} raw, {size-len(mask)} non-relocation flips, "
              f"{len(rows)} destination changes and short extent rejected, CFI OK")
    assert pos == len(blob)
    distinguish(node, doc["records"])
    print("Helper gaps (VA, compiled, target)", sorted(gaps))
    print("Variant sizes", doc["variants"])
if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    print("RE-005 #3912", SHA)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if args.builds:
        a, b = args.builds
        blob, doc = rebuild(node, a)
        assert (blob, doc) == rebuild(node, b)
        print("Two builds identical", len(blob), digest(blob))
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
