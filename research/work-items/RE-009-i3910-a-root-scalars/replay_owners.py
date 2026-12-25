"""RE-009 #3910. Replay the pinned scalar probe against the current ABCI and storage owners."""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("root_scalars", HERE / "verify_scalars.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
from byte_progress import load_registry
from packet_files import as_registered, unchanged

ROOT, v, check = r.ROOT, r.v, r.check
ABCI = "research/work-items/RE-009-node115-abci-low-root-writers"
# #115 VA -> ABCI row, role and input width. Record order differs between the probes.
VISITORS = {0x1419900: (15, "float", 8), 0x14199B0: (7, "fixed", 8), 0x1419D40: (1, "fixed", 1)}


def pinned(registry, name):
    data = (ROOT / name).read_bytes()
    check(v.sha(data) == registry["evidence_sha256"][name], "owner evidence")
    return data


def verify_owners(target, rows, registry):
    """Bind each historical comparison to one complete, registered #115 FDE."""
    evidence, binary = ABCI + "/records.json", ABCI + "/bodies.bin"
    report = json.loads(pinned(registry, evidence))
    bodies = pinned(registry, binary)
    check(report["target_sha256"] == v.SHA and v.sha(bodies) == report["bodies_sha256"], "ABCI bodies")
    historical = r.shard(rows)["windows"]
    check([w["start"] for w in historical] == [*VISITORS, 0x141ADB0], "scalar rows")
    shard = json.dumps(dict(schema_version=1, windows=[historical[-1]])).encode()
    check(unchanged(r.SHARD.relative_to(ROOT), shard), "storage shard")
    raw = bytes.fromhex(pinned(registry, str(HERE.relative_to(ROOT)) + "/rebuilt.hex").decode())
    results = []
    for old in historical:
        start, end = old["start"], old["end"]
        owners = [w for w in registry["windows"] if w["target"] == "node115"
                  and w["start"] < end and w["end"] > start]
        check(len(owners) == 1, "owner count")
        owner, = as_registered(owners, (HERE if start == 0x141ADB0 else Path(ABCI)).name)
        # The registered owner must be the one this packet proves, also on a row that replaced it.
        same_owner = all(owners[0].get(k) == owner.get(k) for k in ("component", "dependency"))
        if start == 0x141ADB0:
            check(owner == old and same_owner, "storage writer")
            continue
        index, role, width = VISITORS[start]
        record = report["records"][index]
        check(same_owner and owner["component"] == "abci" and owner["id"] == f"node115-fp-abci-low-root-{start:x}"
              and "dependency" not in owner and owner["evidence"] == evidence and owner["relocations"] ==
              dict(path=evidence, pointer=["records", index, "relocations"]), "ABCI binding")
        frame = target.frames[start]
        check(start == owner["start"] == record["start"] and end == owner["end"] == record["end"] == frame["end"]
              and record["target_fde"] == frame["fde"], "ABCI extent")
        check((record["role"], record["input_width"]) == (role, width) and
              record["references"] == [a for a, dest in target.got.items() if dest == start], "ABCI references")
        native = target.read(".text", start, end - start)
        check(v.sha(native) == record["target_body_sha256"] == old["target_body_sha256"]
              == owner["target_body_sha256"], "ABCI target")
        off = record["source_offset"]
        source = bodies[off:off + end - start]
        check(v.sha(source) == record["source_body_sha256"] and owner["source"] ==
              dict(path=binary, encoding="binary", offset=off, length=end - start, body_sha256=v.sha(source)),
              "ABCI source")
        fields = record["relocations"]
        original = rows[old["relocations"]["pointer"][1]]["relocations"]
        for field, prior in zip(fields, original, strict=True):
            pos = field["offset"]
            check((pos, field["kind"], field["width"], field["target"]) ==
                  (prior["offset"], prior["type"], 4, prior["target_address"]), "ABCI reference")
            check(v.rel32(source, record["source_va"], pos) == field["compiled"] and
                  v.rel32(native, start, pos) == field["target"], "ABCI operand")
            if field["kind"] == 9:
                check(field["target_destination"] == target.got[field["target"]] == prior["target_value"], "ABCI GOT")
            if prior["name"] == "_Unwind_Resume":
                slot = v.rel32(target.read(".plt", field["target"], 6), field["target"], 2)
                check(field["target_slot"] == slot and target.imports[slot] == prior["name"], "ABCI unwind")
        result = v.compare(source, native, fields)
        check(result["relocation_qualified"] and result["raw_difference_offsets"] == record["raw_difference_offsets"]
              and result["non_relocation_bytes"] == record["unmasked"], "ABCI comparison")
        pos = old["source"]["offset"]
        scalar = raw[pos:pos + end - start]
        check(v.sha(scalar) == old["source"]["body_sha256"], "scalar source")
        pair = v.compare(source, scalar, fields)
        check(pair["relocation_qualified"], "independent source comparison")
        results.append((start, index, record, pair))
    return results


def main():
    registry = load_registry(ROOT)
    target = v.Image(ROOT / "artifacts/node/115/hl-node", target=True)
    print(HERE.name, v.SHA, flush=True)
    archive = str(HERE.relative_to(ROOT))
    saved = json.loads(pinned(registry, archive + "/records.json"))
    raw = bytes.fromhex(pinned(registry, archive + "/rebuilt.hex").decode())
    check(saved["target_sha256"] == v.SHA, "target")
    for path, digest in saved["inputs"].items():
        check(v.sha((ROOT / path).read_bytes()) == digest, path)
    for start, index, record, pair in verify_owners(target, saved["records"], registry):
        print(hex(start), "ABCI row", index, "FDE", hex(record["target_fde"]),
              "inbound pointers", len(record["references"]), "fields", len(record["relocations"]))
        print("ABCI vs archived storage", pair)
    fresh, excerpts = r.build(target)
    print("archived and fresh Rust excerpts identical:", raw == excerpts)
    for old, new in zip(saved["records"], fresh["records"], strict=True):
        for key in ("start", "end", "slots", "credited", "target_body_sha256"):
            check(old[key] == new[key], key)
        start, length = old["start"], old["end"] - old["start"]
        native = target.read(".text", start, length)
        check(v.sha(native) == old["target_body_sha256"], "target bytes")
        if old["credited"]:
            pos = old["source_offset"]
            source = raw[pos:pos + length]
        else:
            source = bytes.fromhex(old["source_hex"])
        check(r.verify(target, old, source, native) == old["comparison"], "archive")
        for before, after in zip(old["relocations"], new["relocations"], strict=True):
            for key in ("name", "offset", "type", "target_address", "target_value"):
                check(before[key] == after[key], key)
        print(hex(start), "slots", old["slots"], "fresh comparison", new["comparison"])


if __name__ == "__main__":
    main()
