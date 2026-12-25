"""Compile and check the #115 archive collector and its layout controls."""
import json
from pathlib import Path
import subprocess
import sys
import importlib.util

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-009-node115-abci-archive-heights").resolve()
spec = importlib.util.spec_from_file_location("archive_heights", BASE / "verify.py")
heights = importlib.util.module_from_spec(spec)
spec.loader.exec_module(heights)
FILTER, TEST, SHA = heights.FILTER, heights.TEST, heights.SHA
build, compare, require, sha = heights.build, heights.compare, heights.require, heights.sha


def test_row(t, va, model):
    _, code, fields, _ = model
    native = t.body(va)
    slots = [row for row, _ in fields]
    result = compare(code, native, slots) if len(code) == len(native) else None
    return dict(va=va, length=len(code), sha256=sha(code), comparison=result,
                match=bool(result and result["relocation_qualified"]))


def run(save):
    t = heights.Target()
    require(sha(t.data) == SHA, "node")
    print("RE-009 #3923 node #115", SHA)
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--release", "--offline",
                    "-p", "probe", "--manifest-path", heights.HARNESS / "Cargo.toml",
                    "--target-dir", heights.OUT, "-j3"], check=True)
    src = (BASE / "probe.rs").read_text()
    models = build(src)
    require(models == build(src), "two independent builds")
    raw, doc = heights.measure(t, models)
    base = json.loads((BASE / "census.json").read_bytes())
    model, row = doc["models"][2], doc["records"][2]
    require(row["start"] == FILTER and row["end"] == 0x3d715dc and
            row["hits"] == [FILTER] and row["equal_size"] == 87, "collector FDE census")
    require(model["sha256"] == base["models"][2]["sha256"], "prior collector")
    code = models[2][1]
    require(raw[model["offset"]:model["offset"]+444] == code, "compiler body")
    require(row["comparison"]["raw_equal_bytes"] == 417 and
            row["comparison"]["equal_non_relocation_bytes"] == 416, "raw comparison")
    require([b["site"] for b in row["bindings"] if b["to"] == hex(TEST)] ==
            ["0x3d7146b","0x3d7150d"], "both predicate edges")
    # The driver can match with a wrong predicate. Distinguish record stride
    # and field position with independently compiled negative cases.
    old = "pub descriptor: [u64; 3],\n    pub height: u64,"
    require(src.count(old) == 1, "layout anchor")
    controls = []
    for kind, new, expected in [
        ("stride40", old + "\n    pub tail: u64,", (False, True)),
        ("height0", "pub height: u64,\n    pub descriptor: [u64; 3],", (True, False)),
    ]:
        mutant = build(src.replace(old, new))
        samples = [test_row(t, FILTER, mutant[2]), test_row(t, TEST, mutant[1])]
        print(kind, [(s["length"], s["match"], s["sha256"]) for s in samples])
        require(tuple(s["match"] for s in samples) == expected, kind)
        controls.append(dict(kind=kind, samples=samples))
    fixed = set(range(444)) - {r["offset"]+i for r in model["relocations"] for i in range(4)}
    native = t.body(FILTER)
    for i in fixed:
        bad = bytearray(native)
        bad[i] ^= 1
        require(not compare(code, bytes(bad), model["relocations"])["relocation_qualified"], i)
    print("rejected", len(fixed), "fixed-byte changes and seven changed destinations")
    # Keep the compiler data and decoded target. Use role names for any
    # path-dependent symbol suffixes in the serialized record.
    for binding in row["bindings"]:
        binding["symbol"] = binding["symbol"].split("17h")[0]
    row["source_offset"] = 0
    row["relocations"] = model["relocations"]
    doc = dict(target_sha256=SHA, records=[row],
               source_unwind=model["unwind"], target=native.hex(), controls=controls,
               probe_sha256=sha(src.encode()), owner=doc["context"])
    for name, data in [("bodies.bin", code), ("census.json", (json.dumps(
            doc, indent=2, default=bytes.hex)+"\n").encode())]:
        path = HERE / name
        if save:
            path.write_bytes(data)
        require(data == path.read_bytes(), name)
        print(name, sha(data))


if __name__ == "__main__":
    run(sys.argv[1:] == ["--save"])
