"""Static #3911 replay and fault injection. Run with python3 -B proof.py."""
import json
import sys
from copy import deepcopy
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from check import authenticate, digest, replay, require
from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records


def reject(label, message, fn):
    try:
        fn()
    except AssertionError as err:
        require(message in str(err), f"unexpected {label} diagnostic: {err}")
        print("rejected", label, "/", message)
    else:
        raise AssertionError(f"accepted {label}")


def controls(packet, r, hits, target, read):
    s, e = r["start"], r["end"]
    shard = "research/byte-windows/fp-transport.json"
    _, owner = hits[shard]
    _, placed = hits[owner["evidence"]]
    _, census = hits[owner["prior_candidate"]["evidence"]]
    source = (packet / "bodies.bin").read_bytes()[r["body_offset"]:r["body_offset"] + e - s]
    fields = census["relocations"]
    reject("shifted target", "owner identity", lambda: authenticate(packet, r, hits, target[1:], read))
    for label, key, diagnostic in [
        ("edited owner", "id", "owner identity"), ("dependency", "dependency", "owner identity"),
        ("swapped component", "component", "owner identity"),
    ]:
        alternate = deepcopy(hits)
        alternate[shard][1][key] = "other"
        reject(label, diagnostic, lambda: authenticate(packet, r, alternate, target, read))
    alternate = deepcopy(hits)
    alternate[shard][1]["prior_candidate"]["relocations"]["pointer"][1] += 1
    reject("prior pointer", "relocation pointer", lambda: authenticate(packet, r, alternate, target, read))
    changed = deepcopy(placed)
    changed["placements"][0]["dest"] = hex(int(changed["placements"][0]["dest"], 0) + 1)
    reject("wrong destination", "PC-relative operand", lambda: replay(changed, source, target, fields))
    changed = deepcopy(placed)
    changed["placements"].append(changed["placements"][0])
    reject("repeated relocation", "repeated compiler field", lambda: replay(changed, source, target, fields))
    changed = deepcopy(placed)
    changed["placements"].pop()
    reject("dropped relocation", "surviving relocations", lambda: replay(changed, source, target, fields))
    changed = deepcopy(fields)
    changed[0]["width"] = 8
    reject("wide mask", "unsupported compiler field", lambda: replay(placed, source, target, changed))
    reject("prior body", "placement prior source", lambda: replay(placed, source[1:], target, fields))
    damaged = bytes([target[0] ^ 1]) + target[1:]
    reject("non-relocation byte", "placement comparison", lambda: replay(placed, source, damaged, fields))
def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    sha = digest(image)
    require(sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "#115")
    text = next(s for s in sections(image) if s["name"] == ".text")
    table = eh_frame_records(image)[1]
    print("node #115", sha, "FDE rows", len(table))
    claims = json.loads((HERE / "bindings.json").read_bytes())
    base = ROOT / "research"
    registry = json.loads((base / "byte-windows.json").read_bytes())
    hits = {int(k, 0): {} for k in claims}
    pins = registry["evidence_sha256"]

    def read(path):
        data = (ROOT / path).read_bytes()
        require(digest(data) == pins[path], path)
        return data

    for path in sorted({p for paths in claims.values() for p in paths}):
        obj = json.loads((base / path).read_bytes())
        for rows in [obj if isinstance(obj, list) else obj.get("records", obj.get("windows"))]:
            for i, row in enumerate(rows):
                start = row.get("start")
                if isinstance(start, str):
                    start = int(start, 0)
                if start in hits and path in claims[hex(start)]:
                    token = digest(json.dumps(row, sort_keys=True, separators=(",", ":")).encode())
                    require(token == claims[hex(start)][path], path)
                    hits[start]["research/" + path] = i, row
    total = unlinked = active = placements = alternative = remaining = full = count = 0
    packet0 = HERE.parent
    for suffix in ("", "-wave2", "-wave3"):
        packet = packet0.with_name(packet0.name.replace("-byte-matches", suffix + "-byte-matches"))
        blob = (packet / "bodies.bin").read_bytes()
        for r in json.loads((packet / "records.json").read_bytes())["windows"]:
            s, e = r["start"], r["end"]
            fde, = [f for f in table if f["start"] == s]
            require(fde["end"] == e and text["address"] <= s < e <= text["address"] + text["size"], "FDE")
            offset = text["offset"] + s - text["address"]
            target = image[offset:offset + e - s]
            original = blob[r["body_offset"]:r["body_offset"] + e - s]
            result = compare(original, target, r["relocations"])
            require(result["relocation_qualified"] and result["raw_equal_bytes"] == r["raw_equal_bytes"], "original")
            rows = hits.pop(s)
            live = {p: row for p, row in rows.items() if "-wave4/" not in p}
            authenticate(packet, r, live, target, read)
            owner, = [row for p, (_, row) in rows.items() if p.startswith("research/byte-windows/")]
            census, = [row for p, (_, row) in rows.items() if p.endswith("/census.json")]
            current, rest = original, census["relocations"]
            for path, (_, row) in rows.items():
                if path.endswith("/comparison.json"):
                    body, residual = replay(row, original, target, census["relocations"])
                    if path == owner["evidence"]:
                        current, rest = body, residual
                    else:
                        alternative += len(census["relocations"]) - len(residual)
            result = compare(current, target, rest)
            require(result["relocation_qualified"], "active")
            placed = len(r["relocations"]) - len(rest)
            total += e - s
            count += 1
            unlinked += r["raw_equal_bytes"]
            active += result["raw_equal_bytes"]
            full += int(current == target)
            placements += placed
            remaining += len(rest)
            print(f'{s:#x}..{e:#x} fde={fde["fde"]:#x} raw={r["raw_equal_bytes"]}'
                  f'->{result["raw_equal_bytes"]}/{e-s} fields={placed}+{len(rest)}'
                  f' original={digest(original)} active={digest(current)} target={digest(target)}')
            if s == 0x2b40880:
                controls(packet, r, live, target, read)
    require(not hits and count == 25, "coverage")
    print("FDEs", count, "bytes", total, "original raw", unlinked, "active raw", active, "full raw", full,
          "placed", placements, "surviving", remaining, "historical fields excluded", alternative)


if __name__ == "__main__":
    main()
