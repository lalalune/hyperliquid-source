"""Replay the complete #115 strict weighted predicate from a release node115-base rlib."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-helpers/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require
from census import ar_members

read_at = shared["read_at"]
GATE = 0x422e280
FIRST = 0x43516d0
CALLER = 0x3bcad50
NEXT = 0x37c4430


def direct(image, address):
    raw = read_at(image, address, 5)
    require(len(raw) == 5, "call extent")
    opcode, disp = struct.unpack("<Bi", raw)
    require(opcode == 0xe8, "not a direct call")
    return address + 5 + disp


def target_body(image, start):
    _, end = image.exact_fde(start)
    return read_at(image, start, end - start)


def context(image):
    relative = image.relative()
    lea = read_at(image, 0x3bcae64, 7)
    location = 0x3bcae6b + struct.unpack_from("<i", lea, 3)[0]
    require(lea[:3] == bytes.fromhex("488d15") and location == 0x6475bd8, "policy location")
    require(image.location(location, relative) == ("base/src/quorum_policy.rs", 72, 9), "policy path")
    require(direct(image, 0x3bcae73) == GATE, "policy call")
    require(direct(image, 0x43516e7) == direct(image, 0x4351727) == 0x37c5980, "key iteration")
    require(direct(image, 0x4351816) == 0x4553fd0, "wrapped map lookup")
    cmp_call = read_at(image, 0x43517a1, 6)
    require(cmp_call[:2] == b"\xff\x15" and
            0x43517a7 + struct.unpack_from("<i", cmp_call, 2)[0] == 0x64dfb50, "key comparator")
    search = HERE.parent / "RE-001-node115-foundation-map-search"
    doc = json.loads((search / "records.json").read_bytes())
    require(doc["target_sha256"] == SHA256, "lookup target")
    row, = [r for r in doc["records"] if r["start"] == 0x4553fd0]
    target = target_body(image, row["start"])
    pos = row["source_offset"]
    src = bytes.fromhex((search / "rebuilt.hex").read_text())[pos:pos + len(target)]
    require(row["source_body_sha256"] == digest(src) and row["target_body_sha256"] == digest(target)
            and compare(src, target, row["relocations"])["relocation_qualified"], "lookup body")
    return [dict(address=a, size=len(target_body(image, a)), sha256=digest(target_body(image, a)))
            for a in (CALLER, FIRST, 0x37c5980, 0x4553fd0, NEXT)]


def verify(image, archive):
    related = context(image)
    funcs = {}
    for member, data in ar_members(archive.read_bytes()):
        if member.endswith(".o"):
            build = shared["common"]["Build"](data)
            for name in build.functions:
                funcs[name] = build
    def function(method):
        name, = [n for n in funcs if n.startswith("_ZN12node115_base13quorum_policy")
                 and method + "17h" in n and "closure" not in n]
        return name
    gate = function("compare_weights")
    build = funcs[gate]
    source, fields = build.functions[gate]
    target = target_body(image, GATE)
    metrics = compare(source, target, fields)
    require(metrics["relocation_qualified"], "gate body")
    symbols = {CALLER: function("selected_weight_exceeds_two_thirds"), FIRST: function("selected_sum")}
    bindings = []
    for (pos, kind, addend, (label, section, _)), (offset, address) in zip(
            build.operands(".text." + gate), [(17, FIRST), (228, NEXT)], strict=True):
        require((pos, kind, addend) == (offset, 4, -4), "call relocation")
        name = shared["bucket"]["code_symbol"](build, label, section)
        if address == NEXT:
            require("btree..map..Iter" in name and "4next17h" in name, "row iteration")
            symbols[address] = name
        require(name == symbols[address], "callee symbol")
        require(direct(image, GATE + pos - 1) == address, "linked callee")
        bindings.append(dict(offset=pos, target=address, symbol=name))
    row = dict(start=GATE, end=GATE + len(target), symbol=gate, source_offset=0,
               source_body_sha256=digest(source), target_body_sha256=digest(target),
               relocations=fields, comparison=metrics, bindings=bindings)
    gaps = []
    for address, name in symbols.items():
        body, masks = funcs[name].functions[name]
        linked = target_body(image, address)
        gaps.append(dict(address=address, source=name, target_size=len(linked), source_size=len(body),
                         source_hex=body.hex(), relocations=masks, target_sha256=digest(linked)))
    print(f"0x{GATE:x}: {metrics['raw_equal_bytes']}/{len(target)} raw, {metrics['relocation_bytes']} relocation bytes")
    print("Caller, selected fold and row iterator source/target sizes:",
          [(g["source_size"], g["target_size"]) for g in gaps])
    return dict(target_sha256=SHA256, records=[row], context=related, other_bodies=gaps), source


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image()
    doc, code = verify(image, args.archive)
    image.blob = bytearray(image.blob)
    for address, failure in [(0x3bcae67, "policy location"), (0x4351817, "wrapped map lookup"),
                             (GATE+17, "linked callee"), (GATE+228, "linked callee"),
                             (0x422e2f7, "gate body"), (0x422e3b4, "gate body"),
                             (0x422e3ee, "gate body")]:
        pos = image.offset(address)
        image.blob[pos] ^= 1
        try:
            verify(image, args.archive)
        except ValueError as exc:
            require(str(exc) == failure, f"unexpected failure at {address:#x}: {exc}")
        else:
            raise ValueError(f"accepted mutation at {address:#x}")
        finally:
            image.blob[pos] ^= 1
    print("Rejected changed location, lookup, two masked calls, both carry branches and final comparison.")
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
