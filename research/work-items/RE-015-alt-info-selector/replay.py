"""Static #3921 InfoRequest and asset context placements for Linux x86-64 #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
M = runpy.run_path(str(HERE.parent / "RE-008-alt-staking-field-placement/replay.py"))
V = M["V"]
check, sha, compare = M["check"], M["sha"], M["compare"]
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PREV = HERE.parent / "RE-012-i3921-info-api-reference-placements"
CRATE = ROOT / "src/node115-first-party-byte-census"
REPORT = str((HERE / "linked-comparison.json").relative_to(ROOT))
CODE = str((HERE / "linked.bin").relative_to(ROOT))
SELECTOR = 0x2744200
PERP, SPOT = 0x2ed7ce0, 0x2ed7f30


def build():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as build_dir:
        out = Path(build_dir) / "census.o"
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib",
                        "--crate-name=node115_first_party_byte_census", "-C", "opt-level=3",
                        "-C", "overflow-checks=yes", "--emit=obj", "-o", out, CRATE / "src/lib.rs"],
                       cwd=ROOT, check=True)
        return V["Object"](out.read_bytes())


def selector(target, obj, previous):
    fn = obj.function("info_request", "visit_str_json")
    # Retain exactly the two references already placed in #3921.
    code = bytearray(fn["body"])
    check(len(fn["relocations"]) == 43, "compiler field count")
    for rel, binding in zip(fn["relocations"][-2:], previous["placements"], strict=True):
        off = rel["offset"]
        check((off, rel["kind"], rel["addend"]) == (binding["offset"], binding["type"], -4),
              "previous placement")
        struct.pack_into("<i", code, off, int(binding["target_va"], 16) - SELECTOR - off - 4)
    check(sha(code) == previous["source_body_sha256"], "partially linked selector")
    operands = M["operands"](obj, dict(fn, relocations=fn["relocations"][:-2]))
    check(operands[0][1] == "switch" and len(operands[0][2]) == 24, "switch")
    plan = M["resolve"](target, {SELECTOR: operands})[SELECTOR]
    for entry, (_, kind, value) in zip(plan, operands, strict=True):
        if kind == "switch":
            entry["arms"] = value
        else:
            check(kind == "simd", "expected cst16")
            entry["vector"] = value.hex()
    return plan


def witness(target, start, key_pos, call_pos, key):
    # Read a held-out serializer. Verify both RIP-relative LEA and rel32 call.
    _, end = target.fde_extent(start)
    body = target.read(start, end - start)
    check(body[key_pos-3:key_pos] == b"\x48\x8d\x35", "peer key")
    addr = start + key_pos + 4 + struct.unpack_from("<i", body, key_pos)[0]
    check(target.read(addr, len(key)) == key, "wrong peer field")
    check(body[call_pos-1] == 0xe8 and b"\xba" + struct.pack("<I", len(key)) in body[key_pos+4:call_pos],
          "peer length and E8")
    callee = start + call_pos + 4 + struct.unpack_from("<i", body, call_pos)[0]
    target.fde_extent(callee)
    return dict(start=start, key_pos=key_pos, field=key.decode(), address=addr,
                call_pos=call_pos, callee=callee)


def serializers(target, records):
    # TwapState and ApiPosition independently exercise both field layouts.
    peers = [witness(target, *args) for args in (
        (0x2ed8740, 200, 215, b"sz"), (0x2f06b30, 245, 260, b"positionValue"),
        (0x2ed8740, 529, 547, b"stopPx"), (0x2f06b30, 196, 214, b"entryPx"),
        (0x2ed8740, 583, 593, b"}"), (0x2ed6f70, 564, 574, b"}"))]
    scalar, optional, close = [peers[i]["callee"] for i in (0, 2, 4)]
    check([x["callee"] for x in peers] == [scalar]*2 + [optional]*2 + [close]*2, "peer disagreement")
    check(scalar != optional and peers[4]["address"] == peers[5]["address"], "peer groups")
    ro = target.section(".rodata")
    oracle = min(p for p in M["occurrences"](target.body(ro), b"oraclePx", ro["addr"]) if p % 8 == 0)
    plans = {}
    for start, keys in [(PERP, ["funding", "openInterest", "prevDayPx", "dayNtlVlm", "premium",
                                "oraclePx", "markPx", "midPx", "dayBaseVlm"]),
                        (SPOT, ["prevDayPx", "dayNtlVlm", "markPx", "midPx", "circulatingSupply",
                                "totalSupply", "dayBaseVlm"])]:
        fields = []
        calls = iter(keys)
        for rel in records[start]["relocations"]:
            off = rel["offset"]
            if rel["kind"] == 4:
                key = next(calls)
                is_optional = key == "midPx" or (start == PERP and key in ("premium", "markPx"))
                role, dest = ("optional", optional) if is_optional else ("scalar", scalar)
            elif start == PERP and off == 291:
                role, dest, key = "aligned literal", oracle, "oraclePx"
            else:
                check(rel["kind"] == 2 and off in (402, 498), "unexpected literal")
                role, dest, key = "peer literal", peers[4]["address"], "}"
            fields.append(dict(offset=off, kind=role, destination=dest, field=key))
        check(next(calls, None) is None, "missing field")
        plans[start] = fields
    return peers, plans


def replay(write):
    image = (ROOT / V["TARGET_REL"]).read_bytes()
    check(sha(image) == DIGEST, "wrong target")
    target = V["Target"](image)
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(version == V["RUSTC_VERSION"], "rustc")
    records = {r["start"]: r for r in json.loads((PREV / "linked-comparison.json").read_bytes())["records"]}
    prior = (PREV / "linked-code.bin").read_bytes()
    obj = build()
    if write:
        check(build().data == obj.data, "object drift")
    peers, plans = serializers(target, records)
    plans[SELECTOR] = selector(target, obj, records[SELECTOR])
    registry = json.loads(M["REGISTRY"].read_bytes()) if write else V["byte_progress"].load_registry(ROOT)
    windows = registry["windows"]
    indices = {r["start"]: i for i, r in enumerate(windows)}
    linked, results = bytearray(), []
    for start, fields in sorted(plans.items()):
        r = records[start]
        i = indices[start]
        current = windows[i]
        old = current["prior_candidate"] if current["evidence"] == REPORT else current
        check(old["id"] == r["id"] and old["component"] == "info-api", "row identity")
        check(target.fde_extent(start) == (start, old["end"]) == (start, r["end"]), "extent")
        a = r["source_offset"]
        code = prior[a:a+r["bytes"]]
        check(sha(code) == old["source"]["body_sha256"] == r["source_body_sha256"], "prior body")
        body = bytearray(code)
        for f, rel in zip(fields, r["relocations"], strict=True):
            off = rel["offset"]
            check(off == f["offset"] and code[off:off+4] == bytes(4) and rel["addend"] == -4, "field")
            struct.pack_into("<i", body, off, f["destination"] - start - off - 4)
        native = target.read(start, len(body))
        check(sha(native) == old["target_body_sha256"] and native == body, hex(start))
        before = compare(code, native, r["relocations"])
        check(before["relocation_qualified"], "prior mask")
        for f in fields:
            bad = body.copy()
            bad[f["offset"]] ^= 8
            check(not compare(bad, native, [])["relocation_qualified"], "mutated field")
        bad = body.copy()
        bad[0] ^= 1
        check(not compare(bad, native, r["relocations"])["relocation_qualified"], "bad opcode")
        source = dict(path=CODE, encoding="binary", offset=len(linked), body_sha256=sha(body))
        new = dict(old, prior_candidate=old, source=source, evidence=REPORT, relocations=None)
        if write:
            windows[i] = new
        else:
            check(new == current, "registration drift")
        results.append(dict(id=r["id"], start=start, end=r["end"], fields=fields,
                            differences=before["raw_difference_offsets"], source=source))
        linked.extend(body)
    stats = dict(bytes=len(linked), gain=sum(len(r["differences"]) for r in results),
                 fields=sum(len(r["fields"]) for r in results))
    report = dict(target_sha256=DIGEST, rustc=version, stats=stats, peers=peers, records=results)
    for path, data in [(REPORT, (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()), (CODE, linked)]:
        if write:
            (ROOT / path).write_bytes(data)
            registry["evidence_sha256"][path] = sha(data)
        else:
            check((ROOT / path).read_bytes() == data and registry["evidence_sha256"][path] == sha(data), path)
    if write:
        M["REGISTRY"].write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
    print(HERE.name, DIGEST, version)
    print(json.dumps(stats, sort_keys=True), "all field and opcode mutations rejected")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    replay(parser.parse_args().write)
