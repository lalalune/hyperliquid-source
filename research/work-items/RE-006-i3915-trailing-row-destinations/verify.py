"""Check all 58 trailing-row references with the row's target operands held out."""
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from packet_files import as_registered  # noqa: E402
import x86_115 as x  # noqa: E402

SOURCE = "RE-006-node115-orderbook-trailing-row-58eeb20"
TRIGGER = "RE-006-node115-orderbook-p03-trigger-row-58ecac0"
INFO = "RE-012-info-spot-trailing-115"
START = 0x58EEB20
SHARD = "research/byte-windows/fp-orderbook-p03.json"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# In compiler relocation order. In contrast to the info-api build the
# price conversion comes first, and size uses the same scale table.
ROLES = """
normal hi bias scale lookup at char hash char integer join format
hi bias scale describe alloc last purr
hi bias minus one round hi bias denominator one round
inf top top half cap hi bias scale kind
token unwrap token unwrap token unwrap spot1 bounds diff sub diff sub
spot2 bounds error vector abort free free resume
""".split()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def packet(name, file):
    return f"research/work-items/{name}/{file}"


def pinned(file, pins):
    raw = (ROOT / file).read_bytes()
    check(sha(raw) == pins[file], file)
    return raw


def symbols(pins):
    # Neither peer holds the trailing-row target bytes.
    trigger_rows = json.loads(pinned(packet(TRIGGER, "compiled.json"), pins))["records"]
    info_rows = json.loads(pinned(packet(INFO, "census.json"), pins))["records"]
    check(len(trigger_rows) == 1, "trigger records")
    check(len(info_rows) == 1, "info records")
    trigger, info = trigger_rows[0], info_rows[0]
    table = {}
    for row in (trigger, info):
        for field in row["relocations"]:
            role = field["role"]
            key = (row["start"], role)
            value = field["base"], field["kind"], field["addend"]
            check(table.setdefault(key, value) == value, f"ambiguous {role}")
    rows = json.loads((ROOT / "research/byte-windows/fp-orderbook.json").read_bytes())["windows"]
    description, = [r for r in rows if r["id"] == "node115-trailing-condition-5a20e80"]
    addresses = {}
    for role in set(ROLES) - {"normal", "describe"}:
        # Only the trigger peer shares the table and the drop specialization.
        choices = [(peer["start"], table[peer["start"], role]) for peer in (trigger, info)
                   if (peer["start"], role) in table]
        if role not in ("scale", "vector"):
            check(len({value for _, value in choices}) == 1, f"peer disagreement: {role}")
        check(choices, f"missing peer role {role}")
        addresses[role] = choices[0]
    for role, peer in (("normal", trigger), ("describe", description)):
        addresses[role] = peer["start"], (peer["start"], 4, -4)
    return addresses, (trigger, info), description


def place(raw, fields, addresses):
    linked = bytearray(raw)
    records = []
    end = 0
    for f, role in zip(fields, ROLES, strict=True):
        source, (base, kind, addend) = addresses[role]
        at = f["offset"]
        check((f["kind"], f["addend"], f["width"]) == (kind, addend, 4), role)
        check(end <= at and raw[at:at + 4] == bytes(4), f"operand {at}")
        struct.pack_into("<i", linked, at, base + addend - (START + at))
        records.append(dict(offset=at, role=role, source=hex(source), base=hex(base),
                            kind=kind, addend=addend))
        end = at + 4
    return bytes(linked), records


def replay(pins):
    raw = pinned(packet(SOURCE, "bodies.bin"), pins)
    prior_rows = json.loads(pinned(packet(SOURCE, "census.json"), pins))["records"]
    check(len(prior_rows) == 1, "source records")
    prior = prior_rows[0]
    check(prior["start"] == START and prior["end"] - START == len(raw) == 1889, "extent")
    check(sha(raw) == prior["source_body_sha256"], "compiler section")
    fields = prior["relocations"]
    addresses, peers, description = symbols(pins)
    linked, records = place(raw, fields, addresses)
    # Freeze the candidate before opening #115. Never resolve an operand
    # from this function, even on a miss.
    image = x.load_image(ROOT / "artifacts/node/115/hl-node", SHA)

    def section(row):
        start, end = image.exact_fde(row["start"])
        check(end == row["end"], "FDE")
        offset = image.offset(start)
        body = image.blob[offset:offset + end - start]
        check(sha(body) == row.get("target_body_sha256", row.get("target_sha256")), hex(start))
        return body

    section(description)
    for peer in peers:
        body = section(peer)
        for f in peer["relocations"]:
            at = f["offset"]
            delta, = struct.unpack_from("<i", body, at)
            check(peer["start"] + at + delta == f["base"] + f["addend"], f["role"])
    target = section(prior)
    before = compare(raw, target, fields)
    # The source census stores totals, without either list of offsets.
    counts = dict(before)
    del counts["raw_difference_offsets"], counts["non_relocation_difference_offsets"]
    check(counts == prior["comparison"] and before["relocation_qualified"]
          and not before["non_relocation_difference_offsets"], "unplaced")
    after = compare(linked, target, [])
    check(after["raw_equal"], after["raw_difference_offsets"])
    wrong = {}
    for role in ("scale", "vector", "normal", "describe"):
        alt = next(f for f in peers[1]["relocations"] if f["role"] == role)
        bad = dict(addresses)
        bad[role] = peers[1]["start"], (alt["base"], alt["kind"], alt["addend"])
        data, _ = place(raw, fields, bad)
        result = compare(data, target, [])
        check(not result["raw_equal"] and compare(data, target, fields)["relocation_qualified"], role)
        wrong[role] = result["raw_difference_offsets"]
    return linked, dict(start=START, end=prior["end"], target_sha256=SHA, unplaced_sha256=sha(raw),
                        source_body_sha256=sha(linked), target_body_sha256=sha(target),
                        before=before["raw_equal_bytes"], after=after["raw_equal_bytes"],
                        wrong_sibling=wrong, placements=records)


def main():
    db = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    pins = db["evidence_sha256"]
    linked, record = replay(pins)
    evidence = packet(HERE.name, "records.json")
    data = packet(HERE.name, "placed.bin")
    check(pinned(data, pins) == linked and json.loads(pinned(evidence, pins)) == record, "evidence")
    check(db["shards"].count(SHARD) == 1, "shard")
    windows = json.loads(pinned(SHARD, pins))["windows"]
    live, = [r for r in windows if r["start"] == START]
    row, = as_registered([live], HERE.name)
    old = row["prior_candidate"]
    check(row["source"] == dict(path=data, encoding="binary", offset=0, length=len(linked),
                                body_sha256=sha(linked)) and row["evidence"] == evidence, "registration")
    check("relocations" not in row and old["source"]["body_sha256"] == record["unplaced_sha256"]
          and old["id"] == row["id"] and old["end"] == row["end"] == record["end"]
          and old["target_body_sha256"] == row["target_body_sha256"] == sha(linked), "prior")
    print(hex(START), record["before"], "->", record["after"], "placed fields", len(ROLES))
    for key, offsets in record["wrong_sibling"].items():
        print(key, "differs at", offsets)


if __name__ == "__main__":
    main()
