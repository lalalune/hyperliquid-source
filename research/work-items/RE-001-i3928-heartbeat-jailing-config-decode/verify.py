#!/usr/bin/env python3
"""RE-001 #3928. Match the HeartbeatJailingConfig MessagePack decoders of #115 (0x4838e90, 0x4aeedc0).

verify.py              recheck the retained bodies against #115 (no build)
verify.py BUILD        the compiled functions of BUILD (build.sh output) must reproduce records.json
verify.py --write BUILD  regenerate records.json and bodies.bin from BUILD
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "bytes_visit_seq_cgu_target", HERE.parent / "RE-001-node115-foundation-bytes-visit-seq-cgu/target.py")
_target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_target)
Target, base = _target.Target, _target.base
match, require, SHA = base.match, base.require, base.SHA
TYPE = "HeartbeatJailingConfig"
WANTED = {
    0x4838E90: "<<HeartbeatJailingConfig as Deserialize>::__Visitor as Visitor>::visit_seq::<SeqDeserializer<Copied<Iter<u8>>, Error>>",
    0x4AEEDC0: "<Deserializer<ReadRefReader<[u8]>>>::any_inner::<<HeartbeatJailingConfig as Deserialize>::__Visitor>",
}
# Each function's sole direct caller in #115: the any_inner, and the heartbeat file reader of RE-001-node115-heartbeat-config.
CALLERS = {0x4838E90: [0x4AEEDC0], 0x4AEEDC0: [0x50DCE20]}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def callee_equal(target, all_roles, role, dest):
    """None when the build does not define the callee (allocator, std); else whether a compiled body matches it."""
    if role not in all_roles:
        return None
    n = target.fdes.get(dest, dest) - dest
    return n > 0 and any(len(m["body"]) == 2 * n and match(m, target.code(dest), dest, target.image) is not None
                         for m in all_roles[role])


def replay(models):
    target = Target()
    by_role = {m["role"]: m for m in models}
    all_roles = {}
    for m in models:
        all_roles.setdefault(m["role"], []).append(m)
    used, records = [], []
    for start, role in sorted(WANTED.items()):
        m = by_role.get(role)
        require(m is not None, f"build has no {role}")
        code = target.code(start)
        require(len(code) == len(m["body"]) // 2, f"{start:#x} length {len(code)} vs {len(m['body']) // 2}")
        edges = match(m, code, start, target.image)
        require(edges is not None, f"{start:#x} differs outside relocation fields")
        body = bytes.fromhex(m["body"])
        fixed = {f["offset"] + j for f in m["fields"] for j in range(4)}
        records.append(dict(
            start=start, end=start + len(code), type=TYPE, role=role, model=len(used),
            source_offset=sum(len(u["body"]) // 2 for u in used),
            target_body_sha256=digest(code), source_body_sha256=digest(body),
            raw_equal=sum(a == b for a, b in zip(code, body)), outside=len(code) - len(fixed),
            callees=[dict(role=r[:300], target=d, equal=callee_equal(target, all_roles, r, d)) for r, d in sorted(set(edges))],
            relocations=[dict(offset=f["offset"], type=f["kind"], addend=f["addend"]) for f in m["fields"]]))
        used.append(m)
    return dict(target_sha256=SHA, models=used, records=records)


def recheck(proof):
    """The retained models and records against #115, without a build."""
    target = Target()
    callers = target.callers(list(WANTED))
    require(sorted(r["start"] for r in proof["records"]) == sorted(WANTED), "record set")
    for r in proof["records"]:
        m, start = proof["models"][r["model"]], r["start"]
        code, body = target.code(start), bytes.fromhex(m["body"])
        edges = match(m, code, start, target.image)
        require(edges is not None and target.fdes[start] == r["end"], f"{start:#x} differs")
        require({(a[:300], b) for a, b in edges} == {(c["role"], c["target"]) for c in r["callees"]}, "callees")
        require(all(c["equal"] is not False for c in r["callees"]), f"a callee of {start:#x} differs")
        require((digest(code), digest(body)) == (r["target_body_sha256"], r["source_body_sha256"]), "digests")
        require(sum(a == b for a, b in zip(code, body)) == r["raw_equal"], "raw equal")
        require(sorted(callers[start]) == CALLERS[start], f"callers of {start:#x}")
    require(TYPE in target.reader_names(0x4AEEDC0), "#115 names the type through the reader's visitor vtable")
    copies = {}
    for r in proof["records"]:
        m = proof["models"][r["model"]]
        same = [s for s, e in target.fdes.items() if e - s == r["end"] - r["start"]]
        copies[r["start"]] = (len(same), [s for s in same if match(m, target.code(s), s, target.image) is not None])
        require(copies[r["start"]][1] == [r["start"]], f"another copy of {r['start']:#x}")
    return copies


EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 -V', 'rustc 1.95.0 (59807616e 2026-04-14)', '$ sha256sum artifacts/node/115/hl-node', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', '$ bash research/work-items/RE-001-i3928-heartbeat-jailing-config-decode/build.sh $T/hb2   (codegen units 16 as build.sh sets)', 'objects 105', '$ python3 -B research/work-items/RE-001-i3928-heartbeat-jailing-config-decode/verify.py $T/hb2   (the build must reproduce the committed records.json)', '0x4838e90: 103 #115 FDEs of this length, matching: 0x4838e90', '0x4aeedc0: 1 #115 FDEs of this length, matching: 0x4aeedc0', '0x4838e90..0x483901a 394 bytes, raw equal 368, outside 7 relocation fields 366 all equal, callees 3 (compiled and equal 3, not built here 0): <<HeartbeatJailingConfig as Deserialize>::__Visitor as Visitor>::visit_seq::<SeqDeserializ', '0x4aeedc0..0x4aefff4 4660 bytes, raw equal 4393, outside 70 relocation fields 4380 all equal, callees 23 (compiled and equal 22, not built here 1): <Deserializer<ReadRefReader<[u8]>>>::any_inner::<<HeartbeatJailingConfig as Deserialize>::', 'windows 2 bytes 5054 raw equal 4761', '$ python3 -B research/work-items/RE-001-i3928-heartbeat-jailing-config-decode/verify.py   (no build)', '0x4838e90: 103 #115 FDEs of this length, matching: 0x4838e90', '0x4aeedc0: 1 #115 FDEs of this length, matching: 0x4aeedc0', '0x4838e90..0x483901a 394 bytes, raw equal 368, outside 7 relocation fields 366 all equal, callees 3 (compiled and equal 3, not built here 0): <<HeartbeatJailingConfig as Deserialize>::__Visitor as Visitor>::visit_seq::<SeqDeserializ', '0x4aeedc0..0x4aefff4 4660 bytes, raw equal 4393, outside 70 relocation fields 4380 all equal, callees 23 (compiled and equal 22, not built here 1): <Deserializer<ReadRefReader<[u8]>>>::any_inner::<<HeartbeatJailingConfig as Deserialize>::', 'windows 2 bytes 5054 raw equal 4761', '$ python3 -B research/work-items/RE-001-i3928-heartbeat-jailing-config-decode/register.py', 'registered 2 in research/byte-windows/consensus-heartbeat-jailing-decode.json', '$ python3 -B tools/run_tests.py --only tests/test_heartbeat_jailing_config_decode_115.py', '', 'Isolated unittest discovery: 1 files attempted; 0 failed.', '$ overlaps.py', '149360 windows 0 overlaps']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("build", nargs="?", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.build:
        proof = replay(base.extract(args.build))
        if args.write:
            records.write_text(json.dumps(proof, separators=(",", ":")) + "\n")
            bodies.write_bytes(base.image_of(proof["models"]))
        require(json.loads(records.read_bytes()) == proof, "packet drift")
    proof = json.loads(records.read_bytes())
    require(bodies.read_bytes() == base.image_of(proof["models"]), "bodies drift")
    copies = recheck(proof)
    for start, (n, hits) in sorted(copies.items()):
        print(f"{start:#x}: {n} #115 FDEs of this length, matching: {' '.join(hex(h) for h in hits)}")
    for r in proof["records"]:
        print(f"{r['start']:#x}..{r['end']:#x} {r['end'] - r['start']} bytes, raw equal {r['raw_equal']}, "
              f"outside {len(r['relocations'])} relocation fields {r['outside']} all equal, callees {len(r['callees'])} "
              f"(compiled and equal {sum(c['equal'] is True for c in r['callees'])}, not built here {sum(c['equal'] is None for c in r['callees'])}): {r['role'][:90]}")
    print("windows", len(proof["records"]), "bytes", sum(r["end"] - r["start"] for r in proof["records"]),
          "raw equal", sum(r["raw_equal"] for r in proof["records"]))


if __name__ == "__main__":
    main()
