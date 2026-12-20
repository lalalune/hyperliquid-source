from pathlib import Path
from collections import Counter
import csv
import functools
import json
import sys

HERE = Path(__file__).resolve().parent
WI, ROOT = HERE.parent, HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, load_registry, require  # noqa: E402

EARLY = [
    "bincode-fork-unwind-records",
    "bincode-fork-container-unwind-records",
    "serialization-unwind-wave1",
    "serialization-unwind-wave2",
    "serialization-unwind-wave3",
]
PACKETS = ["RE-005-node115-" + p for p in EARLY]
COLUMNS = ["start", "end", "ownership", "window", "target_sha256", "prior", "entry"]


@functools.lru_cache(maxsize=1)
def pinned():
    out = {}
    for line in (HERE / "inputs.sha256").read_text().splitlines():
        sha, name = line.split(None, 1)
        tag = Path(name).parent.name
        require(tag not in out, "duplicate input")
        out[tag] = sha
    return out


@functools.lru_cache(maxsize=48)
def read(packet):
    filename = "split.json" if packet == "RE-005-node115-serialization-header-pair" else "records.json"
    path = WI / packet / filename
    data = path.read_bytes()
    require(digest(data) == pinned()[packet], f"previous records changed in {packet}")
    return json.loads(data)


@functools.lru_cache(maxsize=1)
def earlier():
    sources = {}
    for packet in PACKETS:
        doc = read(packet)
        name = "rows" if "rows" in doc else "windows"
        for index, row in enumerate(doc[name]):
            va = int(row["start"], 16)
            require(va not in sources, "duplicate historical window")
            sources[va] = (packet, f"{name}/{index}")
    return sources


def individual(w):
    """Pick the existing frame record when it came after the five aggregate packets."""
    va = w["start"]
    if va in (0x4F2F630, 0x2A95010):
        # The strict-copy records used their registered siblings' compiler bodies.
        other = {0x4F2F630: 0x2AA0EC0, 0x2A95010: 0x22FAA70}[va]
        return earlier()[other]
    if va in (0x26E2C30, 0x2DD2980):
        name = "RE-005-node115-serialization-" + ("header-clock" if va == 0x26E2C30 else "peer-chain")
    else:
        previous = w.get("prior_candidate") or {}
        name = Path(previous.get("evidence", w["evidence"])).parent.name
    if va in (0x2A01300, 0x5B3E0B0, 0x4E09FE0, 0x2CD6DE0, 0x5820410, 0x5823210,
              0x5823BC0, 0x58235D0, 0x2CD8270, 0x4F353A0):
        return "-", "-"
    if va == 0x24E8860:
        return name, "records/0/unwind"
    doc = read(name)
    for group in ("rows", "records", "windows"):
        if not isinstance(doc.get(group), list):
            continue
        for i, row in enumerate(doc[group]):
            if row.get("start") in (hex(va), va) and "program" in row:
                return name, f"{group}/{i}"
    raise ValueError(f"missing prior reference for {va:#x} in {name}")


def snapshot():
    """Regenerate scope.tsv only at the documented reference commit."""
    prior = earlier()
    windows = [w for w in load_registry(ROOT)["windows"]
               if w["target"] == "node115" and w["component"] == "serialization"]
    rows = ["\t".join(COLUMNS)]
    for w in sorted(windows, key=lambda x: x["start"]):
        va = w["start"]
        source = prior[va] if va in prior else individual(w)
        rows.append("\t".join([hex(va), hex(w["end"]), w.get("dependency", "first-party"),
                               w["id"], w["target_body_sha256"], *source]))
    return "\n".join(rows) + "\n"


def inputs():
    with (HERE / "scope.tsv").open() as handle:
        rows = list(csv.DictReader(handle, delimiter="\t"))
    scope = {int(r["start"], 16): r for r in rows}
    require(len(scope) == len(rows) == 247 and
            Counter(r["ownership"] for r in rows) == {"first-party": 193, "vendored-crates": 31, "rust-core": 23},
            "wrong reference scope")
    return scope


def reference(row):
    name = row["prior"]
    if name == "-":
        return None
    record = read(name)
    for key in row["entry"].split("/"):
        record = record[int(key) if key.isdigit() else key]
    return record
