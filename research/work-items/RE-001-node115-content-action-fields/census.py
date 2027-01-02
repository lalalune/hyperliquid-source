"""Rebuild the node 115 serde Content writers. Run from repository root."""
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent.relative_to(ROOT)
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import unwind_compare_115 as unwind
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-content-action-fields-"
# End, LSDA, caller range, direct call, label
CASES = {
    0x45f4180: (0x45f48f3, 0x3440f0, 0x45a38f0, 0x45a3a4b, 0x45a39cc,
                "Serializer::collect_seq for buffered PerpCoin and DecimalString pairs"),
    0x4617840: (0x4617da9, 0x34418c, 0x459da00, 0x459db4f, 0x459dad0,
                "Serializer::collect_seq for buffered ReferenceOracleScalar and config change pairs"),
    0x459d2a0: (0x459d89a, 0x342218, 0x467d990, 0x467db2a, 0x467d9b4,
                "ContentSerializer newtype over token and string pairs (JSON error)"),
    0x459e390: (0x459ea0f, 0x342408, 0x467aab0, 0x467ac76, 0x467aade,
                "ContentSerializer newtype over token and string pairs (MessagePack error)"),
    0x459ea10: (0x459eb39, 0x3424a8, 0x45a84e0, 0x45a8671, 0x45a850c,
                "ContentSerializer newtype over 16 hex-encoded bytes (Cloid)"),
    0x45a43b0: (0x45a459c, 0x343124, 0x4673060, 0x467322f, 0x46730a7,
                "ContentSerializer newtype variant for NodeIp::Ip (IPv4)"),
    0x45a84e0: (0x45a8671, 0x343a94, 0x3be3f10, 0x3be42f2, 0x3be41f4,
                "Content SerializeStruct::serialize_field for Option<Cloid>"),
}
NODE = Path("artifacts/node/115/hl-node")
LITERALS = {0x459578: b"PerpCoin", 0x7db279: b"Unvalidated", 0x7c81de: b"DecimalString",
            0x4596a0: b"nativePx", 0x7c878a: b"usdtUsdcPx", 0x7c8a33: b"ReferenceOracleScalar",
            0x7d9d8e: "".join(f"{i:02}" for i in range(100)).encode(),
            0x7c93bd: b"Cloid", 0x7d39d4: b"UnvalidatedCollection", 0x7d3b2d: b"UnvalidatedString"}
GOT = {
    "_rjem_je_malloc": (0x64df480, 0x6355830),
    "_rjem_je_sdallocx": (0x64df4a0, 0x635de30),
    "handle_alloc_error": (0x64df490, 0x141e251),
    "12handle_error": (0x64df498, 0x141e264),
    "panic_in_cleanup": (0x64df4c0, 0x1680cab),
    "impl_serde9serialize10to_hex_raw": (0x64e4d08, 0x2eabb50),
    "grow_fields": (0x64e5f98, 0x43bc0c0),
    "grow_items": (0x64e5f90, 0x43bbb80),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(test=False):
    candidates = {}
    with TemporaryDirectory(dir="work") as out:
        tmp = Path(out)
        shutil.copyfile(HERE / "Cargo.toml.in", tmp / "Cargo.toml")
        shutil.copyfile(HERE / "Cargo.lock", tmp / "Cargo.lock")
        shutil.copytree(HERE / "src", tmp / "src")
        shutil.copytree("src/node-runtime/vendor/serde-1.0.229", tmp / "serde")
        src = tmp / "serde/src/private/ser.rs"
        if not (sha(src.read_bytes()) == "bea364a6199b57c2aa5a96a6bb0530176850dbeaaee908a6307fe610c873c8e3"):
            raise AssertionError()
        if not (src.read_text().count("\nmod content {") == 1):
            raise AssertionError()
        src.write_text(src.read_text().replace("\nmod content {", "\npub mod content {"))
        args = ["--locked", "--offline", "-j", "2", "--target", "x86_64-unknown-linux-gnu",
                "--manifest-path", str(tmp / "Cargo.toml")]
        env = dict(os.environ, CARGO_TARGET_DIR=str(tmp.resolve() / "target"),
                   RUSTFLAGS=f"-C save-temps --remap-path-prefix={ROOT}=/src --remap-path-prefix={tmp.resolve()}=/probe")
        for mode in ([["test"]] if test else []) + [["build", "--release"]]:
            subprocess.run(["cargo", "+1.95.0", *mode, *args], check=True, env=env)
        deps = tmp / "target/x86_64-unknown-linux-gnu/release/deps"
        objects, constants = [], {}
        for path in deps.glob("token_pairs-*.rcgu.o"):
            buf = path.read_bytes()
            if not buf.startswith(b"\x7fELF"):
                continue
            obj = unwind.Object(buf)
            objects.append(obj)
            for pos, kind, sh, start, length in obj.syms:
                if sh and length in {len(x) for x in LITERALS.values()} and kind == 1:
                    constants[obj.text(pos)] = obj.section(sh)[start:start+length]
        for obj in objects:
            for names, sh, off, size in obj.functions():
                for va, (end, *_) in CASES.items():
                    role = "15serialize_field" if va == 0x45a84e0 else "24serialize_newtype_struct"
                    if va == 0x45a43b0:
                        role = "25serialize_newtype_variant"
                    if va in (0x45f4180, 0x4617840):
                        role = "serde_core3ser10Serializer11collect_seq"
                    if size != end - va or not any(role in name for name in names):
                        continue
                    if not (len(names) == 1):
                        raise AssertionError()
                    if not ("serde..private..ser..content" in names[0] or "11collect_seq" in names[0]):
                        raise AssertionError()
                    if not (va not in candidates and off == 0 and len(obj.section(sh)) == size):
                        raise AssertionError()
                    refs = []
                    for p, (kind, sym, addend) in sorted(obj.relocations(sh).items()):
                        if not (kind in (2, 4, 9) and addend == -4 and p + 4 <= size):
                            raise AssertionError()
                        name = obj.symbol(sym)
                        if kind == 2:
                            if va == 0x45a43b0:
                                _, _, section, value, _ = obj.syms[sym]
                                if not (section and value == 0):
                                    raise AssertionError()
                                literal = obj.section(section)
                            else:
                                literal = constants[name]
                            if not (literal in LITERALS.values()):
                                raise AssertionError()
                            name = literal.decode()
                        refs.append((p, kind, name))
                    candidates[va] = names[0], obj.section(sh), refs, obj.frame(sh, off)
        if not (candidates.keys() == CASES.keys()):
            raise AssertionError()
        if not ((45, 4, candidates[0x459ea10][0]) in candidates[0x45a84e0][2]):
            raise AssertionError()
        helpers = {}
        for va, (_, _, refs, _) in candidates.items():
            for p, kind, symbol in refs:
                dest = binding(va, kind, symbol, p)
                if dest not in (0x46b3cb0, 0x37c3fe0, 0x37c96c0, 0x45a2dd0, 0x64e4d08, 0x3d90d10, 0x46ecd10, 0x46eed80, 0x469a670, 0x4670410):
                    continue
                addr = 0x2eabb50 if dest == 0x64e4d08 else dest
                key = (addr, symbol)
                if key in helpers:
                    continue
                (obj, sh, n), = [(o, section, n) for o in objects for names, section, off, n in o.functions()
                              if symbol in names and off == 0]
                if not (n == len(obj.section(sh))):
                    raise AssertionError()
                fields = [(q, k, obj.symbol(y), d) for q, (k, y, d) in sorted(obj.relocations(sh).items())]
                if addr in (0x37c3fe0, 0x37c96c0):
                    # The outlined probe method is only a tail call. Record its actual destination.
                    if not (n == 5 and obj.section(sh)[0] == 0xe9):
                        raise AssertionError()
                    (p, k, follow, d), = fields
                    if not ((p, k, d) == (1, 4, -4) and "btree..map..Iter" in follow and "4next" in follow):
                        raise AssertionError()
                    (tree, sec, length), = [(o, sect, length) for o in objects
                        for names, sect, off, length in o.functions() if follow in names and off == 0]
                    helpers[addr, follow] = tree.section(sec), [], tree.frame(sec, 0)
                helpers[key] = obj.section(sh), fields, obj.frame(sh, 0)
        return candidates, helpers


def rip(body, base, offset):
    return base + offset + 4 + struct.unpack_from("<i", body, offset)[0]


def binding(va, kind, name, p):
    if kind == 2:
        addr, = [a for a, lit in LITERALS.items() if name.encode() == lit]
        return addr
    if kind == 9:
        if name == "memcpy":
            return 0x64df508
        if "8grow_one" in name:
            name = "grow_fields" if va == 0x45a84e0 else "grow_items"
        slot, = [v[0] for key, v in GOT.items() if key in name]
        return slot
    if "9next_tree" in name:
        return {0x45f4180: 0x37c3fe0, 0x4617840: 0x37c96c0}[va]
    if "UnvalidatedReferenceOracleConfigChange" in name:
        if not (va == 0x4617840):
            raise AssertionError()
        return 0x46b3cb0
    if "58drop_in_place" in name:
        if not ("content..Content$GT" in name):
            raise AssertionError()
        if va in (0x45f4180, 0x4617840):
            return 0x3d90d10 if p in (1406, 1502, 1693, 1773, 974, 1054, 1213, 1293) else 0x46ecd10
        return 0x3d90d10 if p in [1038, 1118, 1325, 1405, 1166, 1262, 1453, 1533] else 0x46ecd10
    if va == 0x45a84e0 and "24serialize_newtype_struct" in name:
        return 0x459ea10
    roles = {"8trailing": 0x4670410, "token_pairs..Unvalidated": 0x469a670, "24serialize_newtype_struct": 0x45a2dd0,
             "95drop_in_place": 0x46eed80, "_Unwind_Resume": 0x63f0a50}
    addr, = [v for k, v in roles.items() if k in name]
    return addr


def measure():
    node = NODE.read_bytes()
    if not (sha(node) == SHA):
        raise AssertionError()
    fdes = {f["start"]: f for f in fde_extents(node)[1] if f["section"] == ".text"}
    with open("research/work-items/RE-001-node115-fde-residual-ledger-s3/residual.tsv") as f:
        rows = list(csv.reader(f, delimiter="\t"))
    for va, (end, lsda, caller, limit, site, _) in CASES.items():
        row, = [r for r in rows if r[0] == hex(va)]
        if not (row[-1] == "" and int(row[1], 16) == fdes[va]["end"] == end):
            raise AssertionError()
        if not (int(row[3], 16) == fdes[va]["lsda"] == lsda):
            raise AssertionError()
        if not (fdes[caller]["end"] == limit and caller <= site < limit - 4):
            raise AssertionError()
        code = node[caller-4096:limit-4096]
        if not (code[site-caller] == 0xe8 and rip(code, caller, site-caller+1) == va):
            raise AssertionError()
        if va in (0x45f4180, 0x4617840):
            outer, end_outer, via, at = {
                0x45f4180: (0x46740e0, 0x46742a6, 0x467410e, 0x46740fa),
                0x4617840: (0x467c640, 0x467c7e2, 0x467c661, 0x467c652),
            }[va]
            if not (fdes[outer]["end"] == end_outer and outer <= at < via < end_outer - 4):
                raise AssertionError()
            if not (node[via-4096] == 0xe8 and rip(node, 4096, via-4096+1) == caller):
                raise AssertionError()
            if not (node[at-4096:at-4093] == bytes.fromhex("488d35")):
                raise AssertionError()
            if not (rip(node, 4096, at-4096+3) == 0x7d39d4):
                raise AssertionError()
            if not (bytes.fromhex("ba15000000") in node[at-4089:via-4096]):
                raise AssertionError()
            continue
        literal, length, at = {
            0x459d2a0: (0x7d39d4, 21, 21), 0x459e390: (0x7d39d4, 21, 26),
            0x45a43b0: (0x7c95c3, 6, 0x27),
            0x459ea10: (0x7c93bd, 5, 29), 0x45a84e0: (0x7b9af8, 1, 0x3be41e3-caller),
        }[va]
        if not (code[at:at+3] == bytes.fromhex("488d35") and rip(code, caller, at+3) == literal):
            raise AssertionError()
        if not (b"\xba" + struct.pack("<I", length) in code[at+7:site-caller]):
            raise AssertionError()
        if va == 0x45a43b0:
            if not (node[literal:literal+6] == b"NodeIp"):
                raise AssertionError()
            if not (code[46:49] == bytes.fromhex("4c8d05") and rip(code, caller, 49) == 0x7c821b):
                raise AssertionError()
            if not (node[0x7c821b:0x7c821d] == b"Ip"):
                raise AssertionError()
            if not (code[63:71] == bytes.fromhex("41b90200000031c9")):
                raise AssertionError()
    if not (node[0x7b9af8] == ord("c")):
        raise AssertionError()
    if not (node[0x7db5c4:0x7db5c4+38] == b"UnvalidatedReferenceOracleConfigChange"):
        raise AssertionError()
    if not (rip(node, 4096, 0x46b3cf4-4096+3) == 0x7db5c4):
        raise AssertionError()
    with NODE.open("rb") as file:
        elf = ELFFile(file)
        for name, delta in [(".text", 4096), (".rodata", 0), (".plt", 4096)]:
            sec = elf.get_section_by_name(name)
            if not (sec["sh_addr"] - sec["sh_offset"] == delta):
                raise AssertionError()
        dyn = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8}
        for slot, addr in GOT.values():
            if not (dyn[slot] == addr and addr in fdes):
                raise AssertionError()
        copy, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == 0x64df508]
        if not (copy["r_info_type"] == 6 and elf.get_section_by_name(".dynsym").get_symbol(copy["r_info_sym"]).name == "memcpy"):
            raise AssertionError()
        stub = node[0x63f0a50-4096:0x63f0a50-4096+6]
        if not (stub[:2] == b"\xff\x25"):
            raise AssertionError()
        slot = rip(stub, 0x63f0a50, 2)
        jump, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == slot]
        if not (jump["r_info_type"] == 7):
            raise AssertionError()
        if not (elf.get_section_by_name(".dynsym").get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"):
            raise AssertionError()
    for addr, literal in LITERALS.items():
        if not (node[addr:addr+len(literal)] == literal):
            raise AssertionError()
    candidates, helpers = build(True)
    if not ((candidates, helpers) == build()):
        raise AssertionError()
    image = unwind.Image(node, unwind.TARGET_NAMES)
    records, blob, support = [], b"", []
    for va, (end, _, caller, limit, site, _) in CASES.items():
        record = compare(va, end, candidates[va], image, node, fdes, dyn)
        record.update(caller=hex(caller), site=hex(site), source_offset=len(blob))
        records.append(record)
        blob += candidates[va][1]
    for (addr, sym), (body, rels, frame) in sorted(helpers.items()):
        target = node[addr-4096:fdes[addr]["end"]-4096]
        extra = dict(start=addr, symbol=sym, source_hex=body.hex(), target_body_sha256=sha(target))
        if addr in (0x37c3fe0, 0x37c96c0, 0x46b3cb0):
            size, orig = {0x37c3fe0: (503, 535), 0x37c96c0: (520, 552), 0x46b3cb0: (466, 1397)}[addr]
            if not (len(target) == orig and len(body) == (5 if "9next_tree" in sym else size)):
                raise AssertionError()
            extra.update(unmatched=True, target_size=orig)
            if "9next_tree" in sym:
                extra.update(tail_call=rels[0][2])
        elif addr == 0x469a670:
            if not (len(body) == 20 and len(target) == 253):
                raise AssertionError()
            extra.update(unmatched=True, target_size=len(target))
        else:
            if not (len(body) == len(target)):
                raise AssertionError()
            cause = unwind.cause(frame, image.frame(addr))
            if not (cause in ("equal", "padding")):
                raise AssertionError()
            operands = []
            for p, k, name, d in rels:
                if not (d == -4 and k in (2, 4, 9)):
                    raise AssertionError()
                dest = rip(target, addr, p)
                if addr == 0x45a2dd0:
                    if not (dest == binding(addr, k, name, p)):
                        raise AssertionError()
                operands.append(dict(offset=p, kind=k, width=4, addend=d, symbol=name, destination=hex(dest)))
            check = byte_progress.compare(body, target, operands)
            if not (check["relocation_qualified"]):
                raise AssertionError()
            extra.update(comparison=check, relocations=operands, unwind=cause)
        support.append(extra)
    return blob, dict(existing_helpers=support, target_sha256=SHA, bodies_sha256=sha(blob), records=records,
                      summary=byte_progress.summarize([r["comparison"] for r in records]))


def compare(va, end, candidate, image, node, fdes, dyn):
    name, obj, refs, frame = candidate
    original = image.frame(va)
    if not (unwind.cause(frame, original) == "equal"):
        raise AssertionError()
    if not (unwind.cause(dict(frame, range=len(obj)-1), original) == "range"):
        raise AssertionError()
    target = node[va-4096:end-4096]
    fields, endpoints = [], []
    for p, k, sym in refs:
        if not (obj[p:p+4] == bytes(4)):
            raise AssertionError()
        addr = binding(va, k, sym, p)
        if not (rip(target, va, p) == addr):
            raise AssertionError((p, sym, hex(addr)))
        if not (k != 4 or addr == 0x63f0a50 or addr in fdes):
            raise AssertionError()
        fields.append(dict(offset=p, kind=k, width=4, addend=-4))
        endpoints.append(dict(symbol=sym, destination=hex(addr), got_target=hex(dyn[addr]) if addr in dyn else None))
    cmp = byte_progress.compare(obj, target, fields)
    if not (cmp["relocation_qualified"] and cmp["relocation_bytes"] == 4 * len(refs)):
        raise AssertionError()
    bad = bytearray(target)
    bad[0] ^= 1
    if not (not byte_progress.compare(obj, bad, fields)["relocation_qualified"]):
        raise AssertionError()
    for p, k, sym in refs:
        bad = bytearray(target)
        bad[p] ^= 1
        if not (byte_progress.compare(obj, bad, fields)["relocation_qualified"]):
            raise AssertionError()
        if not (rip(bad, va, p) != binding(va, k, sym, p)):
            raise AssertionError()
    return dict(start=va, end=end, fde=hex(fdes[va]["fde"]),
               symbol=name, source_body_sha256=sha(obj), target_body_sha256=sha(target),
               comparison=cmp, relocations=fields, destinations=endpoints,
               cfa=frame["cfa"].hex(), target_lsda=original["lsda"].hex(), source_lsda=frame["lsda"].hex())


def build_delta(records, bodies_sha, census_sha):
    bodies, ev = str(HERE / "bodies.bin"), str(HERE / "census.json")
    windows = []
    for i, r in enumerate(records):
        a, end = r["start"], r["end"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{a:x}", label=("serde_core " if "11collect_seq" in r["symbol"] else "serde ") + "1.0.229 " + CASES[a][-1],
            component="action-wire", dependency="vendored-crates",
            target="node115", start=a, end=end, target_body_sha256=r["target_body_sha256"],
            source=dict(path=bodies, encoding="binary", offset=r["source_offset"],
                        length=end-a, body_sha256=r["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO object, serde Content module exposed for probing",
            boundary_basis="Full ELF FDE and complete compiler FUNC with matching entry xref and wrapper literals",
            evidence=ev, relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, ev: census_sha})


if __name__ == "__main__":
    if not (__debug__):
        raise AssertionError()
    blob, doc = measure()
    print(doc["summary"])
    for name, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=1)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        else:
            if not (data == (HERE / name).read_bytes()):
                raise AssertionError(name)
