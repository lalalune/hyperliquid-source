"""Replay the exterior decisions, then test complete #115 extents and controls."""

import argparse
from collections import Counter
import json
from pathlib import Path

import capstone as cs
from measure import FROZEN, apply, fields, read_body
from resolve import COMPILER, packet, read, resolve
from witness import HERE, TARGET, destination, encode, require, sha, u

from byte_progress import compare

RESOLVED = "368398f6220c5f3b04006628b5a54fac10644e70a361b5ba20433d443d31dbb9"
PREFIX = packet("raytail42", "")
TWIN = {0x2600AE0, 0x2600B50}


def inputs():
    for line in (HERE / "INPUTS.sha256").read_text().splitlines():
        h, name = line.split("  ")
        require(sha(Path(name).read_bytes()) == h, "changed input " + name)
    previous = read(HERE / "previous.json", "36f68af3c698607d6bf4211bb003c4eedbb0d02a8bf71f74dcebae2ca6ae0788")
    sibling = read(HERE / "pair.json", "f70bbed4f66ab0aeb721ba1a90ad7a1f77f4a1140a6ff879d3c17fb999c952c1")
    require(len(previous) == 9 and sibling["start"] == 0x2600AE0, "original owners")
    return previous + [sibling]


def frame(e, a, r):
    actual = json.loads(json.dumps(e.frame(a), default=bytes.hex))
    expected = r["frame"]
    require(actual.keys() - {"cie_va", "fde", "lsda_va"} == expected.keys()
            and actual["start"] == a and expected["start"] is None, "frame shape")
    for k in expected.keys() - {"start"}:
        delta = "00000000" if a == 0x37146B0 and k == "cfa" else ""
        rhs = actual[k] + delta if delta else actual[k]
        require(expected[k] == rhs, f"frame {k} {a:#x}")


def field_id(r):
    return [r["offset"], r.get("kind", r.get("type")), r["addend"]]


def compiler_control(e, previous, plan):
    groups = read(HERE / "compiler.json", COMPILER)
    by_id = {w["start"]: w for w in previous}
    for k in ("pair-small", "pair-large", "pair-moved"):
        helper, left, right = groups[k]
        addr = int(plan["pair"]["helper"], 16)
        require(bytes.fromhex(helper["code"]) == e.body(addr, 311) and not helper["fields"], "group")
        frame(e, addr, helper)
        require(left["code"] == right["code"] and left["fields"] == right["fields"], "twin controls")
        require(left["length"] == right["length"] == (97 if k == "pair-moved" else 101), "tag order")
    profiles = {"pair-small": [None, 0x2600AE0, 0x2600B50], "pair-large": [None, 0x2600AE0, 0x2600B50],
                "loop-small": [0x2A1AC50], "loop-large": [0x37146B0],
                "project": [0x282BD80], "stream": [0x364D040]}
    checks = {}
    for k, keys in profiles.items():
        for a, r in zip(keys, groups[k], strict=True):
            if a is None:
                continue
            w = by_id[a]
            code = bytearray(read_body(w))
            require(r["fields"] == list(map(field_id, fields(w))), "compiler offsets")
            patched = []
            for p, _, _ in r["fields"]:
                if code[p:p+4] != bytes(4):
                    patched.append(p)
                    code[p:p+4] = bytes(4)
            require(patched == ([15, 92] if a == 0x2600B50 else []), "existing link words")
            require(len(code) == r["length"] and code == bytes.fromhex(r["code"]), "rebuilt source")
            frame(e, a, r)
            checks[f"{k}/{a:#x}"] = dict(existing=patched, source_sha256=sha(code),
                                         extra_cfa_zero_bytes=4 if a == 0x37146B0 else 0)
    return checks


def subset(plan, a):
    return [r for r in plan["rows"] if r["root"] == hex(a)]


def inspect(e, w, plan):
    """Check the operand boundary without consuming the referenced target bytes."""
    a = w["start"]
    code = read_body(w)
    fs, group = fields(w), subset(plan, a)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(code, 0))
    require(ins[-1].address+ins[-1].size == len(code), "truncated code")
    pos = {i.address+d[0]: i.address+i.size for i in ins if (d := destination(i))}
    seen, remain = set(), []
    for r, f in zip(group, fs, strict=True):
        p = r["offset"]
        require(pos.get(p) == p+4 and field_id(f)[:2] == [p, r["kind"]]
                and f.get("width", f.get("size", 4)) == 4, "complete PC displacement")
        require(not seen.intersection(range(p, p+4)), "duplicate operand")
        seen.update(range(p, p+4))
        if r["destination"] is None:
            require(a in TWIN and p == 36 and code[p:p+4] == bytes(4), "only empty tags can remain")
            remain.append(f)
    require(w["component"] == "abci" and w["target"] == "node115", "owner")
    require(e.fdes[a]["end"] == w["end"] == a+len(code), "FDE extent")
    return code, fs, group, remain


def unchanged(code, raw, extra):
    """Pin every byte, including placeholders. Then require unmasked agreement."""
    return sha(code) == extra["source_body_sha256"] and compare(code, raw, extra["relocations"])["relocation_qualified"]


def controls(a, code, target, group, remain, row, plan):
    assigned = {r["offset"]: r for r in group if r["destination"] is not None}
    open_bytes = {b for r in remain for b in range(r["offset"], r["offset"]+4)}
    # With a rebound hash, each raw mismatch must still be detected by
    # comparing to the full target outside the surviving compiler masks.
    for i, (c, t) in enumerate(zip(code, target, strict=True)):
        mutated = code[:i] + bytes([c ^ 1]) + code[i+1:]
        require(not unchanged(mutated, target, row), "changed source accepted")
        require((c == t) == (i not in open_bytes), "unexpected agreement pattern")
        if i not in open_bytes:
            require(mutated[i] != t, "changed text byte")
    for k in assigned:
        expected = target[k:k+4]
        for bit in range(32):
            value = int.from_bytes(code[k:k+4], "little") ^ (1 << bit)
            require(value.to_bytes(4, "little") != expected, "changed rel32")
    rejected = 0
    for v in assigned.values():
        aliases = {r["destination"] for r in group if r["kind"] == v["kind"]}
        if a == 0x37146B0:
            for key in plan["types"]["matches"].values():
                if v["destination"] in key["alternatives"]:
                    aliases.update(key["alternatives"])
        for other in aliases - {None, v["destination"]}:
            bad = apply(a, code, [dict(v, destination=other)])
            require(not compare(bad, target, remain)["relocation_qualified"], "wrong descriptor or call")
            rejected += 1
    return dict(source_byte_flips=len(code), placed_bits=32 * len(assigned),
                rejected_alternatives=rejected)


def compare_all(previous, plan):
    original = read(HERE / "forecast.json", FROZEN)
    e = u.load_target()
    require(u.SHA256 == TARGET, "wrong target")
    fresh = compiler_control(e, previous, plan)
    out, records = bytearray(), []
    totals, pilot = Counter(), Counter()
    for w in previous:
        a = w["start"]
        code, fs, group, remain = inspect(e, w, plan)
        placed = apply(a, code, group)
        target = e.body(a, len(code))
        require(sha(target) == w["target_body_sha256"], "full #115 FDE")
        before = compare(code, target, fs)
        after = compare(placed, target, remain)
        require(before["relocation_qualified"] and after["relocation_qualified"], "outside masks")
        require((not remain) == after["raw_equal"] and len(remain) < len(fs), "surviving fields")
        require(after["raw_equal_bytes"] >= before["raw_equal_bytes"], "lost matching bytes")
        misses = []
        for r in subset(original, a):
            if r["destination"] is None:
                pilot["withheld"] += 1
                continue
            p = r["offset"]
            b = apply(a, code, [r])
            if b[p:p+4] == target[p:p+4]:
                pilot["hits"] += 1
            else:
                pilot["misses"] += 1
                misses.append(p)
                require(compare(b, target, fs)["relocation_qualified"] and
                        not compare(apply(a, placed, [r]), target, remain)["relocation_qualified"],
                        "wrong pilot accepted")
        require(misses == {0x2600B50: [92], 0x3D2A000: [1302]}.get(a, []), "pilot changes")
        if remain:
            pending = [r for r in group if r["destination"] is None]
            matches = [apply(a, placed, [dict(pending[0], destination=v)]) == target
                       for v in pending[0]["diagnostic"]]
            require(sorted(matches) == [False, True], "two equivalent descriptors")
        row = dict(id=w["id"], start=a, end=w["end"], source_offset=len(out), source_length=len(code),
                   source_body_sha256=sha(placed), target_body_sha256=sha(target), previous_sha256=sha(code),
                   prior_equal=before["raw_equal_bytes"], equal=after["raw_equal_bytes"],
                   prior_masks=len(fs), first_misses=misses, relocations=remain)
        row["controls"] = controls(a, placed, target, group, remain, row, plan)
        totals.update(row["controls"])
        totals.update(bytes=len(code), old=row["prior_equal"], new=row["equal"], exact=int(after["raw_equal"]),
                      fixed=len(fs)-len(remain), retained=len(remain))
        records.append(row)
        out.extend(placed)
    require(pilot == dict(hits=73, misses=2, withheld=5), "first comparison")
    require((totals["bytes"], totals["exact"], totals["fixed"], totals["retained"]) == (5402, 8, 81, 2),
            "coverage totals")
    return dict(target_sha256=TARGET, pilot=pilot, resolved_sha256=RESOLVED,
                compiler=fresh, records=records, totals=totals), bytes(out)


def propose(previous, report):
    entries = []
    for i, (old, row) in enumerate(zip(previous, report["records"], strict=True)):
        source = dict(path=str(PREFIX / "placed.bin"), encoding="binary", offset=row["source_offset"],
                      length=row["source_length"], body_sha256=row["source_body_sha256"])
        note = "Full node115 ABCI FDE. Compiler fields placed from disjoint helper and descriptor evidence."
        if row["start"] in TWIN:
            note += " Conditional small-payload match. The empty-tag descriptor remains unresolved."
        elif row["start"] == 0x3D2A000:
            note += " Callback selection assumes a live use of the co-compiled specialization."
        elif row["start"] == 0x37146B0:
            note += " Four typed receivers use the local shared descriptor runs."
        w = dict(old, prior_candidate=old, source=source, evidence=str(PREFIX / "comparison.json"),
                 source_kind="Rust reconstruction with exterior PC-relative placements",
                 boundary_basis=note)
        if row["relocations"]:
            w["label"] = "ABCI root visitor with an eight-byte value and a trailing empty tag"
            w["relocations"] = dict(path=w["evidence"], pointer=["records", i, "relocations"])
        else:
            w.pop("relocations")
        entries.append(w)
    names = ("placed.bin", "comparison.json", "compiler.json", "resolved.json", "previous.json", "pair.json")
    return dict(windows=entries, data_windows=[],
                evidence_sha256={str(PREFIX / name): sha((HERE / name).read_bytes()) for name in names})


def main():
    cli = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    cli.add_argument("--save", action="store_true", help="create uncommitted comparison and placements")
    cli.add_argument("--propose", type=Path)
    args = cli.parse_args()
    previous = inputs()
    plan = read(HERE / "resolved.json", RESOLVED)
    require(encode(resolve(0)) == encode(resolve(204)) == encode(plan), "changed resolution")
    report, blob = compare_all(previous, plan)
    for name, data in (("comparison.json", encode(report)), ("placed.bin", blob)):
        if args.save:
            with (HERE / name).open("xb") as f:
                f.write(data)
        require(data == (HERE / name).read_bytes(), "changed " + name)
    print("Linux x86-64 #115", TARGET)
    print("original", FROZEN, dict(report["pilot"]))
    print("revised", RESOLVED, "both fills")
    for r in report["records"]:
        print(hex(r["start"]), r["source_length"], "equal", r["prior_equal"], r["equal"],
              "masked fields", r["prior_masks"], len(r["relocations"]))
    print("descriptor leave-out", plan["types"]["leave_out"])
    print("totals", dict(report["totals"]))
    print(sha(blob), "placed.bin")
    print(sha(encode(report)), "comparison.json")
    if args.propose:
        with args.propose.open("xb") as out:
            out.write(encode(propose(previous, report)))


if __name__ == "__main__":
    main()
