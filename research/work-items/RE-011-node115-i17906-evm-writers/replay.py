"""Check #115 EVM legacy IDs, overlap rejection and both live registration orders in isolation."""
import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
INDEX = Path("research/byte-windows.json")
SHARD = Path("research/byte-windows/fp-evm.json")
ITEMS = Path("research/work-items")
WRITERS = [ITEMS / ("RE-011-evm-" + name) for name in ("state-rmp-275dbc0", "hyper-rmp-434af20")]
READERS = [ITEMS / ("RE-011-evm-" + name) for name in ("state-rmp-3197450", "hyper-rmp-33b8530")]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def read(path):
    return json.loads(path.read_bytes())


def verify():
    if not __debug__:
        raise SystemExit("Replay requires Python assertions")
    idx = read(ROOT / INDEX)
    assert idx["targets"]["node115"]["sha256"] == TARGET
    evidence = {str(p / f) for p in READERS + WRITERS for f in ("bodies.bin", "census.json")}
    # Restore the census inputs before constructing the isolated registry.
    sys.path.insert(0, str(ROOT / "tools"))
    from packet_files import as_registered
    rows = read(ROOT / SHARD)["windows"]
    for packet in READERS + WRITERS:
        rows = as_registered(rows, packet.name)
    wanted = [w for w in rows if w["evidence"] in evidence]
    original = [w for w in wanted if w["start"] in {0x275dbc0, 0x518d280, 0x434af20}]
    assert len(wanted) == 9 and len(original) == 3
    # Recreate the old writer IDs, preserving every byte and evidence reference.
    legacy = [dict(w, id=w["id"].replace("-write-rmp-", "-rmp-")) for w in original]
    assert len({w["id"] for w in legacy + wanted}) == 12
    idx["windows"] = []
    idx["shards"] = [str(SHARD)]
    idx["evidence_sha256"] = {k: idx["evidence_sha256"][k] for k in sorted(evidence)}
    SHARD.parent.mkdir(parents=True)
    INDEX.write_text(json.dumps(idx))
    SHARD.write_text(json.dumps(dict(schema_version=1, windows=legacy)))
    for p in WRITERS + READERS:
        p.mkdir(parents=True)
        for name in ("census.py", "census.json", "bodies.bin", "register.py"):
            if (ROOT / p / name).is_file():
                shutil.copyfile(ROOT / p / name, p / name)
    for name in ("RE-011-evm-tx-collect-1768fe0", "RE-011-i3918-evm-tx-write-2331bf0",
                 "RE-011-node115-evm-block-node-176cc20", "RE-011-evm-hyper-drop-3030f20",
                 "RE-011-node115-evm-sealedblock-seq-1802490", "RE-008-staking-byte-sequences",
                 "RE-008-alt-state-decoders", "RE-011-alt-evm-decoders"):
        (ITEMS / name).symlink_to(ROOT / ITEMS / name, target_is_directory=True)
    # The registrar resolves its project root from its own filename.
    Path("tools").mkdir()
    for name in ("register_census_delta", "byte_windows_io", "byte_progress", "elf_index", "reproduce", "fde_extents"):
        shutil.copyfile(ROOT / "tools" / (name + ".py"), Path("tools") / (name + ".py"))
    for name in ("provenance/artifacts.json", idx["targets"]["node115"]["path"]):
        Path(name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, name)
    sys.path.insert(0, str(Path("tools").resolve()))
    import byte_progress

    def check(rows):
        assert not read(INDEX)["windows"]
        assert sorted(read(SHARD)["windows"], key=lambda w: w["start"]) == sorted(rows, key=lambda w: w["start"])

    def readers():
        for p in READERS:
            subprocess.run([sys.executable, "-B", str(p / "register.py")], check=True)

    def writers():
        for p in WRITERS:
            runpy.run_path(str(p / "census.py"))["register"]()

    # The current registrar preserves another packet's rows even under
    # a shared prefix. The old removal transcript remains in replay.log.
    reader_rows = [w for w in wanted if w not in original]
    readers()
    check(reader_rows + legacy)
    print("Reader registration retained all three legacy writer IDs", flush=True)
    before = INDEX.read_bytes(), SHARD.read_bytes()
    try:
        writers()
    except SystemExit as error:
        assert str(error) == ("node115-evm-state-write-rmp-275dbc0 overlaps registered "
                              "window node115-evm-state-rmp-275dbc0"), error
    else:
        raise AssertionError("duplicate writer extent was accepted")
    assert (INDEX.read_bytes(), SHARD.read_bytes()) == before
    print("Duplicate writer rejected without changing the index or shard", flush=True)

    # Start a separate current-ID trial from an empty scratch registry.
    SHARD.write_text(json.dumps(dict(schema_version=1, windows=[])))
    readers()
    check(reader_rows)
    for operation in (writers, readers, writers):
        operation()
        check(wanted)
        print("All nine comparisons retained after", operation.__name__, flush=True)
    result = byte_progress.load_coverage(Path.cwd(), INDEX, [{"id": "evm", "artifact": "node115"}])
    assert len(result["windows"]) == 9
    assert all(w["relocation_qualified"] for w in result["windows"])
    checked = [w for w in result["windows"] if w["id"] in {row["id"] for row in original}]
    totals = tuple(sum(w[k] for w in checked) for k in ("bytes", "raw_equal_bytes", "equal_non_relocation_bytes"))
    assert totals == (2472, 2255, 2232)
    print(TARGET, "writer bytes, raw equal, equal outside relocations", *totals)


if __name__ == "__main__":
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as scratch:
        os.chdir(scratch)
        try:
            verify()
        finally:
            os.chdir(ROOT)
