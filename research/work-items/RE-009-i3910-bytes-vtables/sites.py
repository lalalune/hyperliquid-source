"""Join the conditional table set only to open calls that pass the receiver check."""
from collections import Counter
import csv
import json
from importlib.util import module_from_spec, spec_from_file_location

from census import WORK, TARGET, EMPTY, cs, methods, require
from proof import FP, Flow

DEP = WORK / "RE-009-i3910-indirect-dep"
SCOPE = WORK / "RE-009-i3910-storage-integration"
ROLES = {"bytes_input_clone": (0, "clone", 2), "bytes_clone_result_drop": (32, "result", 4),
         "bytes_archive_header_drop": (32, "drop", 4), "bytes_drop": (32, "drop", 92)}


def prior(path):
    packet = json.loads((path / "records.json").read_bytes())
    require(packet["target_sha256"] == TARGET, "receiver proof target")
    return {(r["start"], r["pc"]): r for r in packet["sites"] if r["mechanism"] in ROLES}


def index(path, keys):
    with path.open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    result = {tuple(r[k] for k in keys): r for r in rows}
    require(len(rows) == len(result), "repeated instruction")
    return result


def verify_site(site, transfer, previous, rebuilt, insn):
    method = site["method"]
    offset, group, _ = ROLES[method]
    require(site["kind"] == "open" and site["targets"] == "" and site["cells"] == "0",
            "do not promote a conditional call")
    require(previous == rebuilt and previous["classification"] == "dynamic" and
            not previous["targets"] and not previous["target_symbols"] and previous["mechanism"] == method,
            "receiver proof")
    require(insn.mnemonic == transfer["instruction"] == previous["op"] == "call"
            and insn.op_str == transfer["operand"] == previous["operands"] and
            len(insn.operands) == 1 and insn.operands[0].type == cs.CS_OP_MEM
            and not insn.operands[0].mem.index and insn.operands[0].mem.disp == offset,
            "decoded method")
    if method == "bytes_clone_result_drop":
        require(previous["evidence"]["empty_table"] == hex(EMPTY), "empty alternative")
    return group


def audit(b):
    spec = spec_from_file_location("dependency_proof", DEP / "verify.py")
    dep = module_from_spec(spec)
    spec.loader.exec_module(dep)
    image = dep.Image()
    methods.clones(b)
    prior_by_lane = {"storage": prior(FP), "dependency": prior(DEP)}
    keys = ("lane", "start", "pc")
    sites = index(SCOPE / "sites.tsv", keys)
    transfers = index(SCOPE / "indirect.tsv", keys)
    selected = {k for k in sites if sites[k]["method"] in ROLES}
    require(selected == {(lane, *k) for lane, rows in prior_by_lane.items() for k in rows},
            "two ledgers and historical evidence")
    counts = Counter(sites[k]["method"] for k in selected)
    require(counts == {k: n for k, (_, _, n) in ROLES.items()}, "site census")
    functions, controls = {}, {}
    rows = ["lane\tstart\tpc\tmethod\tbytes\tdispatch\tconditional_set\n"]
    for lane, start, pc in sorted(selected, key=lambda k: (k[0], int(k[2], 16))):
        key = (lane, start, pc)
        site, transfer = sites[key], transfers[key]
        prior_row = prior_by_lane[lane][start, pc]
        a = int(start, 16)
        if a not in functions:
            functions[a] = Flow(b, a) if lane == "storage" else dep.Flow(image, a)
        g = functions[a]
        insn = g.ins[int(pc, 16)]
        if lane == "storage":
            proof = methods.drops(g, insn)
            rebuilt = dict(start=start, op=insn.mnemonic, operands=insn.op_str, pc=pc, **proof)
        else:
            rebuilt = dep.classify(g, insn, {})
        group = verify_site(site, transfer, prior_row, rebuilt, insn)
        controls.setdefault(site["method"], (site, transfer, prior_row, rebuilt, insn))
        rows.append("\t".join([*key, site["method"], insn.bytes.hex(), insn.op_str, group]) + "\n")
    return "".join(rows).encode(), controls
