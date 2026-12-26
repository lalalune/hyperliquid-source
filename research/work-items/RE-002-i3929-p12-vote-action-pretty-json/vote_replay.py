"""Fail-closed lineage checks for first-party serializers replayed by this packet.

Repeated measurements do not register windows or add comparison credit. A replay
is accepted only when its exact packet, span, unlinked body, target body, vote
record and sole selected registry `prior_candidate` lineage agree. The three
spans that also crossed registry-shard ownership are pinned below to their
expected RE-007 owner and evidence.
"""

import hashlib
import sys
import json
from functools import lru_cache
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import previous  # noqa: E402

PACKET = HERE.relative_to(ROOT).as_posix()
RECORDS = f"{PACKET}/records.json"
RISK_COMPARISON = "research/work-items/RE-007-alt-serde-visitor-links/comparison.json"
RISK_BODIES = "research/work-items/RE-007-alt-serde-visitor-links/placed.bin"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

REPLAYS = {
    0x269B490: dict(
        packet="research/work-items/RE-001-node115-first-party-serialize-census",
        census_record=18,
        vote_record=120,
        end=0x269B61A,
        census_offset=7284,
        vote_offset=17060,
        source_sha256="cfbf49d47d0d1783019fe0c7db80b00615a49bf5630e0ed6cd487237d28eda21",
        target_sha256="f16f7178d47bc98f84980323ee7396fc8a135441ec0f18c47eb12823bc9f6f7e",
        registry_id="node115-fp-ser-risk-269b490",
    ),
    0x23CCBC0: dict(
        packet="research/work-items/RE-001-node115-first-party-serialize-wave2-census",
        census_record=6,
        vote_record=5,
        end=0x23CCD0E,
        census_offset=2375,
        vote_offset=1888,
        source_sha256="b9c60b01a0812dd66213dbb82c78050152f11c5a602a0f45f0124edadaa3a2c5",
        target_sha256="7e646471a7e29cd7d7c07a0505f22312d83b0d201b034fa9abd9f15147db592a",
        registry_id="node115-fp-ser2-risk-23ccbc0",
    ),
    0x2898530: dict(
        packet="research/work-items/RE-001-node115-first-party-serialize-wave3-census",
        census_record=17,
        vote_record=164,
        end=0x28987D5,
        census_offset=10414,
        vote_offset=42245,
        source_sha256="3b608f224b5bb223b685d441b84be9dd7eb648e4b7f73be24f2255290b84fe1e",
        target_sha256="dd424c4dfbb1aa2dcc6ff285e5edd9c1a97df1dbb7f362fe7beb5ad97f921cfa",
        registry_id="node115-fp-ser3-risk-2898530",
    ),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


@lru_cache(maxsize=1)
def load_vote():
    return json.loads((HERE / "records.json").read_bytes()), (HERE / "bodies.bin").read_bytes()


@lru_cache(maxsize=8)
def load_census(packet):
    return json.loads((Path(packet) / "records.json").read_bytes())


@lru_cache(maxsize=1)
def registry_windows():
    index = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    windows = list(index["windows"])
    for shard in index["shards"]:
        windows.extend(json.loads((ROOT / shard).read_bytes())["windows"])
    return windows


def _same_registered_replay(packet, rec, interval, src, tgt):
    start, end, label = interval
    if label != RECORDS:
        return False
    packet_rel = Path(packet).resolve().relative_to(ROOT).as_posix()
    pin = REPLAYS.get(start)
    if pin is not None and (packet_rel != pin["packet"] or end != pin["end"]):
        return False

    size = end - start
    if len(src) != size or len(tgt) != size:
        return False
    source_sha, target_sha = sha(src), sha(tgt)
    if (rec["start"], rec["end"], rec["source_body_sha256"], rec["target_body_sha256"]) != (
            start, end, source_sha, target_sha):
        return False
    if pin is not None and (rec["source_offset"], source_sha, target_sha) != (
            pin["census_offset"], pin["source_sha256"], pin["target_sha256"]):
        return False

    census_hits = [i for i, row in enumerate(load_census(packet)["records"])
                   if (row["start"], row["end"], row["source_offset"],
                       row["source_body_sha256"], row["target_body_sha256"]) == (
                           start, end, rec["source_offset"], source_sha, target_sha)]
    if len(census_hits) != 1:
        return False
    census_record = census_hits[0]
    if pin is not None and census_record != pin["census_record"]:
        return False

    vote, vote_bodies = load_vote()
    if vote["target_sha256"] != TARGET_SHA256:
        return False
    vote_hits = [(i, row) for i, row in enumerate(vote["records"])
                 if (row["start"], row["end"], row["source_body_sha256"], row["basis"]) == (
                     start, end, source_sha, "literals")]
    if len(vote_hits) != 1:
        return False
    vote_record, row = vote_hits[0]
    if pin is not None and (vote_record, row["source_offset"]) != (
            pin["vote_record"], pin["vote_offset"]):
        return False
    offset = row["source_offset"]
    if vote_bodies[offset:offset + size] != src:
        return False

    owners = [w for w in registry_windows()
              if w.get("target") == "node115" and w["start"] < end and start < w["end"]]
    if len(owners) != 1:
        return False
    owner = owners[0]
    if (owner["start"], owner["end"], owner["target_body_sha256"]) != (start, end, target_sha):
        return False
    # The middle replay moved to exchange. Its earlier visitor link remains the same.
    component, packet_name = (("exchange", "RE-010-node115-agy-exchange-relocation-fields")
                              if start == 0x23CCBC0 else ("risk", "RE-007-node115-agy-risk-relocation-fields"))
    wave = f"research/work-items/{packet_name}"
    if pin is not None and owner["evidence"] == f"{wave}/records.json":
        if (owner["component"] != component or owner["source"]["path"] != f"{wave}/placed.bin"
                or owner["source"]["body_sha256"] != target_sha or owner.get("relocations")):
            return False
        owner = previous(owner)
        if owner["component"] != component:
            return False
    if pin is not None and (owner["id"], owner["evidence"], owner["source"]["path"]) != (
            pin["registry_id"], RISK_COMPARISON, RISK_BODIES):
        return False

    prior = owner["prior_candidate"]
    if pin is not None and (prior["id"], prior["start"], prior["end"],
                            prior["target_body_sha256"]) != (
                                pin["registry_id"], start, end, target_sha):
        return False
    if prior["evidence"] != f"{packet_rel}/records.json":
        return False
    if prior["source"] != dict(path=f"{packet_rel}/bodies.bin", encoding="binary",
                               offset=rec["source_offset"], body_sha256=source_sha):
        return False
    return prior["relocations"]["pointer"] == ["records", census_record, "relocations"]


def same_registered_replay(packet, rec, interval, src, tgt):
    """Return true only for one fully authenticated, already-owned replay."""
    try:
        return _same_registered_replay(packet, rec, interval, src, tgt)
    except (KeyError, IndexError, TypeError, ValueError):
        return False
