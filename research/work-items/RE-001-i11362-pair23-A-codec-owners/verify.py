"""Part of #11362. Replay the codec double claims against #115 and the scoped inventories."""
import argparse
from collections import Counter
import csv
import gzip
import hashlib
import io
import json
import mmap
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
OWN = WORK / "RE-001-node115-function-owners"
CODE = WORK / "RE-005-node115-serialization-codec-closure"
MAPPED = WORK / "RE-005-node115-serialization-mapped-inventory"
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PIN = "979e2fa219541d989738686f494d3d5c00d0d557"
sys.path.insert(0, str(CODE.resolve()))
import indirect
import closure  # RE-005, Flow only. No cache and no whole-registry loader.


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ReadOnlyImage(mmap.mmap):
    """Support the section-name indexing used by the existing Image loader."""
    def index(self, byte, start):
        end = self.find(bytes([byte]), start)
        check(end >= start, "unterminated section name")
        return end


def rows(path, key):
    with path.open() as stream:
        result = {}
        for r in csv.DictReader(stream, delimiter="\t"):
            v = int(r[key], 16)
            check(v not in result, f"duplicate {key} in {path}")
            result[v] = r
        return result


def frame_end(image, start, fde):
    # The three node CIEs use DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    at = image.offset(fde)
    length, delta, rel, size = struct.unpack_from("<IIii", image.data, at)
    check(image.within(fde, ".eh_frame") and length >= 12 and
          image.within(fde + length + 3, ".eh_frame"), "bad FDE extent")
    check(fde + 4 - delta in (0xca6ed8, 0x103d604, 0x13d7108), "unexpected CIE")
    check(fde + 8 + rel == start and size > 0, f"bad FDE at {fde:#x}")
    return start + size


def audit_frames(image):
    # Stream the owner and index rows in order. Re-read each FDE, not just its start.
    unknown = {}
    frames = {}
    with gzip.open(OWN / "owners.tsv.gz", "rt") as a, Path("work/index/node-115-fde.tsv").open() as b:
        previous = count = 0
        readers = [csv.DictReader(f, delimiter="\t") for f in (a, b)]
        for row, ix in zip(*readers, strict=True):
            v = int(row["start_va"], 16)
            fde = int(ix["fde_va"], 16)
            end = frame_end(image, v, fde)
            check(previous <= v and int(ix["start_va"], 16) == v and
                  end == int(row["end_va"], 16) == int(ix["end_va"], 16)
                  and end - v == int(row["size"]), f"frame mismatch {v:#x}")
            previous = end
            count += 1
            frames[v] = end
            if row["class"] == "unknown":
                unknown[v] = row["evidence"]
    check(count == 135313 and len(unknown) == 2357, "unexpected owner baseline")
    return frames, unknown


def body(image, start, end):
    check(image.within(start, ".text") and image.within(end - 1, ".text"), "out of .text")
    offset = image.offset(start)
    return image.data[offset:offset + end - start]


def classify(v, claim, mapping):
    lists = claim["inventories"].split()
    if "serialization" not in lists:
        check(v not in mapping and claim["owner"] == "component:serialization",
              "non-claim must have an independent serialization decision")
        return "owner only"
    scope = mapping[v]["scope"]
    if scope == "serialization":
        return "in scope"
    check(scope.startswith("registered_elsewhere:") or scope == "caller_crate_composite_boundary",
          "unknown mapped scope")
    return "boundary"


def validate_position(role, value):
    if role == "entry":
        check(value is not None and value[0] == "L", "entry needs a stack-built coder")
    elif role == "codec, coder not traced":
        check(value is None, "missing or spurious coder")
    else:
        index = {"decoder": 1, "encoder": 2}[role]
        check(value is not None and value[0] == index, "wrong coder argument")


def decisions(image, frames, double, codec, mapping):
    focus = sorted(double.keys() & codec.keys())
    named = {v for v, r in double.items() if "serialization" in r["inventories"].split()}
    check(set(focus) == named | {0x2dd2980} and len(named) == 41, "codec claim set")
    end = {v: int(r["end"], 16) for v, r in codec.items()}
    check(all(frames[v] == e for v, e in end.items()), "codec FDE mismatch")
    flow = closure.Flow(image, end)
    decisions = [["start", "end", "target_sha256", "inventories", "scope", "disposition",
                  "codec_role", "codec_allocation", "state_before", "sites"]]
    calls = [["claim", "caller", "site", "instruction_hex", "callee", "register", "provenance"]]
    for v in focus:
        row, claim = codec[v], double[v]
        check(end[v] == int(claim["end_va"], 16), "claim extent")
        if v in mapping:
            check(end[v] == int(mapping[v]["end_va"], 16), "mapped extent")
        role = row["role"]
        decision = classify(v, claim, mapping)
        sites = 0
        for peer in re.findall(r"\b[0-9a-f]{7}\b", row["basis"]):
            pair = (v, int(peer, 16))
            caller, callee = pair[::-1] if row["basis"].startswith("receives from") else pair
            reg = "rsi" if codec[callee]["role"] in ("decoder", "varint") else "rdx"
            matches = [(a, regs[reg]) for a, dst, regs in flow.calls(caller) if dst == callee]
            check(matches, f"absent codec edge {caller:#x} -> {callee:#x}")
            for at, value in matches:
                validate_position(role, value)
                ins = next(flow.engine.disasm(body(image, at, end[caller]), at, count=1))
                check(ins.mnemonic in ("call", "jmp"), "edge opcode")
                calls.append([hex(v), hex(caller), hex(at), ins.bytes.hex(), hex(callee), reg,
                              json.dumps(value, separators=(",", ":"))])
                sites += 1
        check(sites, f"no witness for {v:#x}")
        decisions.append([hex(v), hex(end[v]), sha(body(image, v, end[v])), claim["inventories"],
                          mapping.get(v, {}).get("scope", "-"), decision, role, row["owner"],
                          claim["state"], sites])
    check(Counter(row[5] for row in decisions[1:]) ==
          {"boundary": 33, "in scope": 8, "owner only": 1}, "scope partition")
    return decisions, calls


def render(table):
    buffer = io.StringIO()
    csv.writer(buffer, delimiter="\t", lineterminator="\n").writerows(table)
    return buffer.getvalue().encode()


def allocations(image, frames, unknown, codec, double):
    # Restrict retained rows to the four review cohorts. Parse one registry shard at a time.
    moves = rows(OWN / "proposed-moves.tsv", "start_va")
    selected = unknown.keys() | codec.keys() | double.keys() | moves.keys()
    found, serial = {}, set()
    index = json.loads(Path("research/byte-windows.json").read_bytes())
    check(index["targets"]["node115"]["sha256"] == SHA, "registry digest")
    for file in [None, *index["shards"]]:
        windows = index["windows"] if file is None else json.loads(Path(file).read_bytes())["windows"]
        for win in windows:
            if win["target"] != "node115":
                continue
            start = win["start"]
            owner = ("dependency:" + win["dependency"]) if win.get("dependency") else win["component"]
            if owner == "serialization":
                serial.add(start)
            if start not in selected:
                continue
            check(start not in found and frames[start] == win["end"], f"window extent {start:#x}")
            check(sha(body(image, start, frames[start])) == win["target_body_sha256"],
                  f"window body {start:#x}")
            found[start] = (win["id"], owner, win.get("comparison_mode") or "aligned")
    check(serial == {v for v, r in codec.items() if r["owner"] == "serialization"},
          "codec owner set drift")
    check(all(found[v][1:] == (r["owner"], "aligned") for v, r in codec.items()),
          "codec allocation drift")
    check(len(serial) == 192 and sum(frames[v] - v for v in serial) == 101429, "codec denominator")
    stats = {}
    for group in ("unknown", "doubles", "codec"):
        cohort = {"unknown": unknown, "doubles": double.keys(), "codec": codec.keys()}[group]
        partition = Counter()
        for v in cohort:
            label = found[v][2] if v in found else "no window at start"
            partition[label] += 1
        stats[group] = dict(partition)
    by_kind = {}
    for v, r in moves.items():
        if v not in found:
            status = "no window at start"
        elif found[v][1] == r["proposed_owner"].removeprefix("component:"):
            status = "allocation agrees"
        elif found[v][1].startswith("dependency:"):
            status = "dependency"
        else:
            status = "other allocation"
        by_kind.setdefault(r["kind"], Counter())[status] += 1
    stats["proposals_by_current_allocation"] = by_kind
    stats["codec_allocations"] = Counter(found[v][1] for v in codec)
    stats["serialization_count"] = len(serial)
    stats["serialization_bytes"] = sum(frames[v] - v for v in serial)
    stats["reviewed_windows"] = len(found)
    stats["selected_ids_allocations_modes_sha256"] = sha(render(
        [[hex(v), *found[v]] for v in sorted(found)]))
    missing = sorted(unknown.keys() - found.keys())
    slots = {v: [] for v in missing}
    for place, dest in image.relative.items():
        if dest in slots:
            slots[dest].append(place)
    assignments = {indirect.DROP: "object_drop<hyper::Error>", indirect.BACKTRACE: "no_backtrace"}
    check(assignments.keys() <= slots.keys(), "new registry entries for the two methods")
    residual = [["start", "end", "historical_reason", "relative_slots", "inferred_owner", "method"]]
    for v in missing:
        residual.append([hex(v), hex(frames[v]), unknown[v], " ".join(map(hex, sorted(slots[v]))),
                         "crate:anyhow" if v in assignments else "", assignments.get(v, "")])
    stats["unknown_without_start_window"] = {
        "bytes": sum(frames[v] - v for v in missing),
        "with_relative_pointer": sum(bool(x) for x in slots.values()),
        "data_rel_ro": sum(any(image.within(a, ".data.rel.ro") for a in x) for x in slots.values()),
        "inferred_by_this_packet": len(assignments),
    }
    return stats, render(residual)


def controls(image, frames, double, codec, mapping):
    def rejected(operation):
        try:
            operation()
        except ValueError:
            return
        raise ValueError("corruption was accepted")

    rejected(lambda: validate_position("entry", (1, ())))
    rejected(lambda: validate_position("decoder", ("L", -128)))
    rejected(lambda: validate_position("encoder", (1, ())))
    rejected(lambda: validate_position("codec, coder not traced", (1, ())))
    v = 0x2ceaf00
    rejected(lambda: decisions(image, frames | {v: frames[v] - 1}, double, codec, mapping))
    rejected(lambda: decisions(image, frames, double,
                                codec | {v: codec[v] | {"basis": "forwards to 5821150"}}, mapping))
    rejected(lambda: classify(v, double[v], mapping | {v: {"scope": "unreviewed"}}))
    rejected(lambda: decisions(image, frames, {k: r for k, r in double.items() if k != v}, codec, mapping))
    return 8


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", action="store_true", help="also audit the pinned registry snapshot")
    parser.add_argument("--write", action="store_true", help="regenerate packet outputs")
    args = parser.parse_args()
    double = rows(OWN / "double-claims.tsv", "start_va")
    codec = rows(CODE / "inventory.tsv", "start")
    mapping = rows(MAPPED / "inventory.tsv", "start_va")
    check((len(double), len(codec), len(mapping)) == (639, 337, 243), "input counts")
    print(f"RE-001 #11362 node #115 {SHA}")
    with TARGET.open("rb") as f, ReadOnlyImage(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        image = closure.ownership.Image(data)
        check(sha(data) == SHA, "digest")
        frames, unknown = audit_frames(image)
        methods = indirect.review(image, frames, unknown.keys(), body)
        print("Two historical unknowns in five indirect tables, controls rejected",
              methods["controls_rejected"])
        review, calls = decisions(image, frames, double, codec, mapping)
        output = {"claims.tsv": render(review), "sites.tsv": render(calls)}
        output["indirect.json"] = (json.dumps(methods, indent=2) + "\n").encode()
        print(f"{len(frames)} FDEs, {len(unknown)} historical unknowns")
        print(f"{len(review)-1} reviewed, {len(calls)-1} call sites")
        print("Rejected controls", controls(image, frames, double, codec, mapping))
        if args.registry:
            stats, output["residual.tsv"] = allocations(image, frames, unknown, codec, double)
            stats["baseline"] = PIN
            stats["node115_sha256"] = SHA
            output["registry.json"] = (json.dumps(stats, indent=2, sort_keys=True) + "\n").encode()
            print(f"{stats['reviewed_windows']} unique full FDE target digests verified")
        for name, raw in output.items():
            path = HERE / name
            if args.write:
                path.write_bytes(raw)
            check(path.read_bytes() == raw, name + " does not replay")
            print(sha(raw), name)


if __name__ == "__main__":
    main()
