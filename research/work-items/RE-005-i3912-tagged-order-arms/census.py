"""RE-005 #3912. Compare four tagged rmp serializers without running either ELF."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

WINDOW_PREFIX = "node115-aw-tagged-order-arms-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Name, wire tag, dispatch block, target length, CGU profile, literal operands in instruction order.
SPECS = {
    0x46c8ad0: ("CreateVault", "createVault", 0x36b2acc, 470, "six",
                "name description initialUsd nonce maxUsdcFee"),
    0x46c9b70: ("CancelByCloid", "cancelByCloid", 0x36b256c, 480, "six",
                "cancels UnvalidatedCollection f"),
    0x46d3da0: ("TrailingStopOrder", "trailingStop", 0x36b3f0a, 998, "seven",
                "asset isBuy sz reduceOnly retracement RetracementWire px RetracementWire pct"),
    0x46db740: ("Liquidate", "liquidate", 0x36b3181, 713, "seven",
                "user defaultLiquidator request LiquidateRequest Isolated asset LiquidateRequest Cross liquidator_to_assets"),
}
CALLS = {
    0x471b870: "serialize_struct", 0x41c6110: "write_str", 0x3d517e0: "write_uint",
    0x471aea0: "serialize_field", 0x419bf60: "serialize_newtype_struct",
    0x3d52310: "to_u8", 0x43bd550: "finish_grow", 0x43bd910: "do_reserve_and_handle",
    0x3d4f6d0: "write_map_len", 0x4199640: "serialize_bool", 0x41a8710: "serialize_newtype_variant",
    0x3d50270: "write_array_len", 0x471b130: "serialize_field", 0x2eabb50: "to_hex_raw",
    0x41a7750: "serialize_struct_variant", 0x4127f90: "serialize_field", 0x41287b0: "serialize_field",
}


def digest(data):
    return sha256(data).hexdigest()


def pc(code, base, offset):
    return base + offset + 4 + struct.unpack_from("<i", code, offset)[0]


class Image:
    def __init__(self, path, expected=None):
        data = path.read_bytes()
        if expected:
            assert digest(data) == expected
        self.elf = ELFFile(BytesIO(data))
        self.frames = {f["start"]: f for f in eh_frame_records(data)[1]}
        self.relative = {r["r_offset"]: r["r_addend"] for r in
                         self.elf.get_section_by_name(".rela.dyn").iter_relocations()
                         if r["r_info_type"] == 8}

    def read(self, va, n):
        self.elf.stream.seek(next(self.elf.address_offsets(va, n)))
        result = self.elf.stream.read(n)
        assert len(result) == n
        return result

    def body(self, va):
        sec = self.elf.get_section_by_name(".text")
        end = self.frames[va]["end"]
        assert sec["sh_addr"] <= va < end <= sec["sh_addr"] + sec["sh_size"]
        return self.read(va, end - va)

    def unwind(self, va):
        def record(a):
            return self.read(a, 4 + int.from_bytes(self.read(a, 4), "little"))
        frame = self.frames[va]
        assert frame["lsda"] is None
        # Exclude only CIE distance and initial PC from the FDE.
        f = record(frame["fde"])
        return dict(cie=record(frame["cie"]).hex(), fde_length=f[:4].hex(),
                    range_and_program=f[12:].hex(), lsda=None)


def caller(node, va):
    variant, tag, block, *_ = SPECS[va]
    b = node.read(block, 106)
    assert b[:4] == bytes.fromhex("4883c608") and b[101] == 0xe8 and pc(b, block, 102) == va
    refs = {}
    for i, word in enumerate(("Action", variant, "type", tag)):
        k = 4 + 21 * i
        assert b[k:k+3] == bytes.fromhex("488d05")
        dest = pc(b, block, k + 3)
        assert node.read(dest, len(word)) == word.encode()
        assert int.from_bytes(b[k+17:k+21], "little") == len(word)
        refs[word] = hex(dest)
    return dict(site=hex(block+101), literals=refs, block_hex=b.hex())


def candidate(folder, name):
    image = Image(folder / "tagged_arm_rmp")
    sym, = [s for s in image.elf.get_section_by_name(".symtab").iter_symbols()
            if name + "Action$GT$9serialize" in s.name and s["st_size"]]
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
    return image, sym["st_value"], sym.name, raw, rows


def bindings(node, va, rows, image=None, start=None):
    target = node.body(va)
    literals = iter(SPECS[va][-1].split())
    result = []
    for r in rows:
        k = r["offset"]
        assert r["width"] == 4 and r["addend"] == -4
        dest = pc(target, va, k)
        entry = dict(offset=k, target=hex(dest))
        if image:
            src = pc(image.body(start), start, k)
        if r["kind"] == 2 and dest not in node.frames:
            lit = next(literals)
            assert node.read(dest, len(lit)) == lit.encode()
            if image:
                assert image.read(src, len(lit)) == lit.encode()
            entry.update(literal=lit)
        else:
            if r["kind"] == 9:
                assert target[k-2:k] == b"\xff\x15" and dest == 0x64e4d08
                dest = node.relative[dest]
                entry.update(got_target=hex(dest))
                if image:
                    src = image.relative[src]
            else:
                assert r["kind"] in (2, 4) and target[k-1] == 0xe8
            assert CALLS[dest] in r["symbol"]
            entry.update(helper=CALLS[dest], target_length=len(node.body(dest)))
            if image:
                entry.update(compiled_length=len(image.body(src)))
        result.append(entry)
    assert next(literals, None) is None
    return result


def helper_checks(folder, mode, node, refs, rows):
    """Measure direct callees as context only, including aliases of a single section."""
    wanted = {}
    for ref, row in zip(refs, rows):
        if "helper" in ref:
            name = row["symbol"].removeprefix(".text.")
            wanted[name] = ref
    checks = {}
    for obj in sorted((folder / mode).glob("*.o")):
        data = obj.read_bytes()
        if not any(s.encode() in data for s in wanted if s not in checks):
            continue
        elf = ELFFile(BytesIO(data))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym.name not in wanted or not sym["st_size"]:
                continue
            ref = wanted[sym.name]
            target = node.body(int(ref.get("got_target", ref["target"]), 16))
            sec = elf.get_section(sym["st_shndx"])
            start, size = sym["st_value"], sym["st_size"]
            raw = sec.data()[start:start+size]
            assert size == ref["compiled_length"]
            item = dict(target=ref["target"], target_sha256=digest(target), object_sha256=digest(raw),
                        compiled_length=size, target_length=len(target))
            if len(target) == size:
                tab = elf.get_section_by_name(".rela" + sec.name)
                rels = [dict(offset=r["r_offset"]-start, width=4, kind=r["r_info_type"],
                             addend=r["r_addend"]) for r in tab.iter_relocations()
                        if start <= r["r_offset"] < start + size] if tab else []
                item["relocations"] = rels
                item["non_reloc_diffs"] = compare(raw, target, rels)["non_relocation_difference_offsets"]
            checks[sym.name] = item
    assert set(checks) == set(wanted), set(wanted) - set(checks)
    return checks


def rebuild(node, folder):
    records, blob = [], bytearray()
    for va, (name, tag, _, size, profile, _) in SPECS.items():
        image, start, sym, raw, rows = candidate(folder / profile, name)
        target = node.body(va)
        assert len(target) == len(raw) == size, (name, len(raw))
        metrics = compare(raw, target, rows)
        assert metrics["relocation_qualified"] and compare(image.body(start), target, rows)["relocation_qualified"]
        assert node.unwind(va) == image.unwind(start)
        refs = bindings(node, va, rows, image, start)
        records.append(dict(start=va, end=va+size, name=name, tag=tag, profile=profile,
                            symbol=sym, source_offset=len(blob), source_body_sha256=digest(raw),
                            target_body_sha256=digest(target), target_fde=hex(node.frames[va]["fde"]),
                            caller=caller(node, va), unwind=node.unwind(va), relocations=rows,
                            bindings=refs, comparison=metrics,
                            helpers=helper_checks(folder, profile, node, refs, rows)))
        blob.extend(raw)
    controls = {}
    for mode, va in [("shared", 0x46d3da0), ("fewer", 0x46c8ad0)]:
        _, _, _, raw, _ = candidate(folder / mode, SPECS[va][0])
        controls[mode] = dict(length=len(raw), sha256=digest(raw))
        assert len(raw) != SPECS[va][3], controls
    return bytes(blob), dict(target_sha256=SHA, records=records, controls=controls)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        # Retain the comparison but do not duplicate an existing node115-dcopy window.
        if va in {0x46c9b70}:
            continue
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"Tagged rmp {r['name']}Action::serialize ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Helper length gaps in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA
    assert [r["start"] for r in doc["records"]] == list(SPECS)
    pos = 0
    for r in doc["records"]:
        va = r["start"]
        name, tag, _, size, profile, _ = SPECS[va]
        assert (name, tag, profile) == (r["name"], r["tag"], r["profile"])
        assert r["source_offset"] == pos and r["end"] == va + size
        raw = blob[pos:pos+size]
        pos += size
        target = node.body(va)
        assert len(target) == size and hex(node.frames[va]["fde"]) == r["target_fde"]
        assert digest(raw) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"]
        assert node.unwind(va) == r["unwind"] and caller(node, va) == r["caller"]
        rows = r["relocations"]
        refs = bindings(node, va, rows)
        assert refs == [{k: v for k, v in x.items() if k != "compiled_length"} for x in r["bindings"]]
        metrics = compare(raw, target, rows)
        assert metrics == r["comparison"] and metrics["relocation_qualified"]
        mask = {r["offset"] + i for r in rows for i in range(4)}
        for i in range(size):
            if i in mask:
                continue
            damaged = bytearray(raw)
            damaged[i] ^= 1
            assert not compare(damaged, target, rows)["relocation_qualified"]
        for ref in refs:
            k = ref["offset"]
            assert pc(target, va, k) == int(ref["target"], 16)
            damaged = bytearray(target)
            damaged[k] ^= 1
            # The mask alone accepts this. The target binding must reject it.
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
    print("Source controls:", doc["controls"])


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
