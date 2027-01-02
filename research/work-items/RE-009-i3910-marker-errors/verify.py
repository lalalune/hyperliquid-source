#!/usr/bin/env python3
"""Predict all 27 operands from disjoint evidence and only then score on node #115."""
import argparse
import gzip
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

import compiler
from compiler import HERE, PARENT, PIN, body, digest, one, require
from image import Image, RMP, SHA, WINDOWS, apply
from layout import LOST, ablations, controls, predict

ARTIFACT = Path("artifacts/node/115/hl-node")
AGY = PARENT.parent / "RE-009-node115-agy-storage-relocation-fields"


def build_prediction(n, capture):
    anchors = json.loads((PARENT/"anchors.json").read_text())
    for va in (0x167fa70, 0x1689750, 0x5ca7ea0, 0x1686bd0, 0x1686b70, 0x168aa10):
        record = anchors[hex(va)]
        raw = n.text(va)
        require(record["start"] == va and record["end"] == va+len(raw)
                and record["target_body_sha256"] == digest(raw), "disjoint anchor " + hex(va))
    answer, proof, witnesses = predict(n)
    placed, owners = {}, {}
    for pc, pkg in zip(RMP, "abc", strict=True):
        obj = capture["crates"][pkg]["rmp"]
        owners[pc] = obj
        placed[pc] = apply(obj, pc, answer[pc])
    print("erased", len(WINDOWS), "windows", sum(x[1] for x in WINDOWS.values()), "bytes")
    print("Display", len(proof["display"]), "adapters", proof["references"], "sites", proof["callers"], "FDEs")
    for pc in RMP:
        print(hex(pc), "marker", hex(answer[pc][1]), "I/O", hex(answer[pc][3]), digest(placed[pc]))
    # Revealing the separate controls cannot affect these already-formed predictions.
    removed, checks = controls(n, proof)
    tests = ablations(proof, witnesses)
    print("I/O controls", len(checks["controls"]), "edges, 18 unique, 2 ambiguous, 0 excluded")
    print("Display removal", tests["leave_one_out"], "interleaved",
          [r["unique"] for r in tests["interleaved"].values()])
    va, text = n.parts[".text"]
    scratch = bytearray(text)
    for pc, (_, length, _, _) in WINDOWS.items():
        require(not any(scratch[pc-va:pc-va+length]), "first erasure")
        scratch[pc-va:pc-va+length] = b"\xcc"*length
    for at in removed:
        scratch[at-va:at-va+4] = b"\xcc"*4
    n.parts[".text"] = va, bytes(scratch)
    del scratch, text
    n.boundaries.clear()
    require(predict(n) == (answer, proof, witnesses), "held-out controls affected prediction")
    print("identical after 0xcc fill plus", len(removed), "extra operands erased")
    return owners, answer, placed, proof, checks, witnesses, tests


def differences(a, b):
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


def score(n, owners, answer, placed, proof):
    # These historical outputs and linked bytes are deliberately opened last.
    legacy = json.loads((PARENT/"records.json").read_text())["records"]
    earlier = (PARENT/"placed.bin").read_bytes()
    promoted = json.loads((AGY/"records.json").read_text())["records"]
    filled = (AGY/"placed.bin").read_bytes()
    wave = (PARENT.parent/"RE-001-node115-first-party-wave4-consolidation/bodies.bin").read_bytes()
    cases = [int(x, 16) for x in proof["name_sets"]]
    helpers = [int(x, 16) for x in proof["helper_sets"]]
    require(body(PIN["rmp"]) == body(PIN["string"]) and
            len(body(PIN["string_debug"])) == 20 and len(body(PIN["rmp_io"])) == 9, "payload negative")
    with ARTIFACT.open("rb") as stream:
        require(digest(stream.read()) == SHA, "changed node")
        text = ELFFile(stream).get_section_by_name(".text")
        origin, data = text["sh_addr"], text.data()
    results = []
    for base in RMP:
        obj, values, actual = owners[base], answer[base], placed[base]
        prior = one(r for r in legacy if r["start"] == base)
        upstream = one(r for r in promoted if r["start"] == base)
        size = WINDOWS[base][1]
        target = data[base-origin:base-origin+size]
        require(target == actual and len(actual) == size == 326, "linked bytes")
        frame = n.exceptions(base, obj)
        require(frame == prior["unwind"], "prior unwind")
        raw = body(obj)
        old = WINDOWS[base][3]
        require(raw == wave[old:old+size] and digest(raw) == prior["raw_source_sha256"]
                == upstream["source_body_sha256"], "unchanged original object")
        edge_sites = {}
        for ins in n.cs.disasm(target, base):
            if ins.imm_size == 4 and ins.mnemonic == "call":
                off = ins.address-base+ins.imm_offset
                edge_sites[off] = (2 if ins.bytes[0] != 0xe8 else 4, ins.operands[0].imm)
            if ins.disp_size == 4 and "rip" in ins.op_str:
                edge_sites[ins.address-base+ins.disp_offset] = (2, ins.address + ins.size + ins.disp)
        require(sorted(edge_sites) == [f[0] for f in obj["fields"]], "complete instruction fields")
        basic, fields = bytearray(actual), []
        for (off, kind, add, symbol), dest, old, placed_field in zip(
                obj["fields"], values, prior["operands"], upstream["fields"], strict=True):
            require((off, kind, add, dest) == (placed_field["offset"], placed_field["kind"],
                    placed_field["addend"], int(placed_field["destination"], 16)), "AGY discrepancy")
            require(edge_sites[off] == (kind, dest) and old["base"] == dest and add == -4, "decoded reference")
            changed = off in LOST
            require(old["conditional"] == changed, "changed historical mask")
            if changed:
                basic[off:off+4] = bytes(4)
            fields.append(dict(offset=off, kind=kind, addend=add, symbol=symbol, destination=hex(dest),
                               conditional=changed, bytes=actual[off:off+4].hex()))
        p, q = prior["source_offset"], upstream["placed_offset"]
        require(earlier[p:p+size] == basic and digest(basic) == prior["source_body_sha256"]
                and filled[q:q+size] == actual and digest(actual) == upstream["placed_body_sha256"],
                "historical comparisons")
        for off in range(size):
            damaged = bytearray(actual)
            damaged[off] ^= 1
            require(damaged != target, "accepted corruption")
        require(actual[:-1] != target and apply(obj, base+1, values) != target, "length or base mutation")
        wrong = 0
        for marker in cases:
            for helper in helpers:
                if (marker, helper) == (values[1], values[3]):
                    continue
                altered = values.copy()
                altered[1], altered[3], altered[6] = marker, helper, helper
                require(apply(obj, base, altered) != target, "alternative destination")
                wrong += 1
        require(wrong == 23, "cartesian alternatives")
        results.append(dict(id=upstream["id"], start=base, end=base+size, source_offset=len(results)*size,
                            member=obj["member"], fields=fields, unwind=frame, relocations=[],
                            raw_source_sha256=digest(raw), source_body_sha256=digest(actual),
                            target_body_sha256=digest(target), raw_difference_offsets=differences(raw, target),
                            prior_difference_offsets=differences(basic, target), equal_after=326,
                            rejected_alternatives=wrong, rejected_flips=size))
        print(hex(base), "raw", size-len(differences(raw, target)), "prior", size-len(differences(basic, target)),
              "prediction", size, "FDE", frame["fde"], "alternatives rejected", wrong)
    return dict(target_sha256=SHA, records=results)


def main():
    p = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    p.add_argument("--record", action="store_true")
    args = p.parse_args()
    capture = json.loads((HERE/"compiler.json").read_text())
    compiler.verify(capture)
    with ARTIFACT.open("rb") as f:
        n = Image(f)
        comment = ELFFile(f).get_section_by_name(".comment").data()
        require(b"rustc version 1.95.0 " in comment and b"Linker: LLD 22.1.2 " in comment, "tool versions")
    print("Linux x86-64 node #115", SHA)
    owners, answer, placed, proof, checks, witnesses, tests = build_prediction(n, capture)
    results = score(n, owners, answer, placed, proof)
    artifacts = {"placed.bin": b"".join(placed[p] for p in RMP), "support.tsv.gz": witnesses}
    for name, thing in (("records", results), ("layout", proof), ("controls", checks), ("ablation", tests)):
        artifacts[name+".json"] = (json.dumps(thing, indent=2, sort_keys=True)+"\n").encode()
    for name, generated in artifacts.items():
        path = HERE/name
        packed = name.endswith(".gz")
        if args.record:
            path.write_bytes(gzip.compress(generated, mtime=0) if packed else generated)
        old = gzip.decompress(path.read_bytes()) if packed else path.read_bytes()
        require(old == generated, "changed " + name)
        print(name, digest(old), "(uncompressed)" if packed else "(as stored)")
    print("PASS 27 operands, nine inferred from disjoint layout, 978 bytes, three existing vendored functions")


if __name__ == "__main__":
    main()
