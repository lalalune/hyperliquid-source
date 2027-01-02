"""Static #3921 check of the shared inner-query destructor and its vtable users."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import copy
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

def _strict_object_pairs_268_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "info_batch10", HERE.parent / "RE-015-node115-info-api-identity-batch-10/verify.py")
elf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elf)
require, sha = elf.require, elf.sha
START = 0x29EC2E0
STREAM = "RE-015-node115-stream-f-"
INPUTS = {
    "stream_f_async_rpc": HERE.parent / (STREAM + "async-and-rpc-logic-byte-matches/main.rs"),
    "stream_f_w2_small": HERE.parent / (STREAM + "logic-wave2-byte-matches/small.rs"),
    "stream_f_w3_small": HERE.parent / (STREAM + "logic-wave3-byte-matches/small.rs"),
    "control": HERE / "control.rs",
}
RUSTC = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", "-C", "opt-level=3",
         "-C", "overflow-checks=yes", "-C", "relocation-model=pie", "-C", "codegen-units=1", "--emit=obj"]


def object_tables(raw):
    obj = elf.Object(raw)
    symbols = list(struct.iter_unpack("<IBBHQQ", obj.section(".symtab")[1]))
    for index, fields in obj.relocations.items():
        name, data = obj.sections[index]
        if not name.startswith(".data.rel.ro.") or len(data) != 32:
            continue
        if [o for o, _, _ in fields] != [0, 24]:
            continue
        drop, poll = [symbols[info >> 32] for _, info, _ in fields]
        drop_name, body = obj.sections[drop[3]]
        if "AbciStateInfoHandler" not in drop_name:
            continue
        poll_name, code = obj.sections[poll[3]]
        require("drop_in_place" in drop_name and "AbciStateInfoHandler" in poll_name
                and "closure" in poll_name, "drop and poll sections")
        require(all(info & 0xffffffff == 1 and add == 0 for _, info, add in fields)
                and drop[4] == poll[4] == 0, "R_X86_64_64 at section starts")
        yield dict(drop=drop_name.removeprefix(".text."), body=body.hex(),
                   fields=[[o, info & 0xffffffff, add] for o, info, add in obj.relocations.get(drop[3], [])],
                   poll=poll_name.removeprefix(".text."), poll_sha256=sha(code),
                   layout=list(struct.unpack("<QQ", data[8:24])))


def compile_tables(tmp):
    tables = {}
    for crate, source in INPUTS.items():
        path = tmp / (crate + ".o")
        subprocess.run(RUSTC + ["--crate-name", crate, "-o", path, source], check=True, cwd=tmp)
        rows = list(object_tables(path.read_bytes()))
        require(rows and len({row["drop"] for row in rows}) == 1, "shared drop per object")
        for row in rows:
            symbol = row.pop("poll")
            require(symbol not in tables, "unique poll")
            tables[symbol] = row
    return tables


def references(node, pointers):
    """Bounded xrefs in the registered outer polls and two metadata constructors."""
    starts = sorted(node.fdes)
    refs = defaultdict(list)
    for first, last in [(0x2978090, 0x2978090), (0x297CC60, 0x2983570), (0x2A6A660, 0x2A6A660)]:
        disasm = subprocess.check_output(
            ["objdump", "-d", f"--start-address={first}", f"--stop-address={node.fdes[last]}",
             ROOT / elf.NODE], text=True)
        for match in re.finditer(r"^\s*([0-9a-f]+):.*\blea\s+.*\(%rip\).*# ([0-9a-f]+) ", disasm, re.M):
            pc, table = (int(value, 16) for value in match.groups())
            if pointers.get(table) != START:
                continue
            caller = starts[bisect_right(starts, pc) - 1]
            end = node.fdes[caller]
            require(caller >= first and pc + 7 <= end, "caller FDE")
            require(pc + 7 + struct.unpack("<i", node.read(pc + 3, 4))[0] == table, "table reference")
            refs[table].append(dict(start=caller, end=end, lea=pc, sha256=sha(node.read(caller, end - caller))))
    require(len(refs) == 42 and sum(map(len, refs.values())) == 43, "vtable references")
    return refs


def observations(node):
    """Use only the original unlinked poll records as witnesses, never placed operands."""
    census = {}
    for wave in (6, 8, 9):
        folder = HERE.parent / f"RE-001-node115-first-party-wave{wave}-consolidation"
        records = json.loads((folder / "census.json").read_text(), object_pairs_hook=_strict_object_pairs_268_0134)["records"]
        census.update({r["start"]: r for r in records if r["component"] == "info-api"})
    section = next(s for s in node.sections if s["name"] == ".rela.dyn")
    data = node.data[section["offset"]:section["offset"] + section["size"]]
    pointers = {p: a for p, k, a in struct.iter_unpack("<QQq", data) if k == 8}
    refs = references(node, pointers)
    group = range(0x6442720, 0x6442DC0, 32)
    others = [[p, pointers[p], pointers[p + 24]] for p in group if pointers[p] != START]
    require(Counter(d for _, d, _ in others) == {0x29E1380: 5, 0x29E1D20: 1, 0x29EFBF0: 5},
            "other drop slots")
    require(all(node.fdes[d] > d + 1 and poll in node.fdes for _, d, poll in others), "nontrivial neighbors")
    users = []
    for address in sorted(p for p, a in pointers.items() if a == START):
        poll = pointers[address + 24]
        record = census[poll]
        require(record["end"] == node.fdes[poll] and
                record["target_body_sha256"] == sha(node.read(poll, node.fdes[poll] - poll)), "poll FDE")
        users.append(dict(vtable=address, poll=poll, symbol=record["symbol"], xrefs=refs[address],
                          poll_sha256=record["source_body_sha256"],
                          layout=list(struct.unpack("<QQ", node.read(address + 8, 16)))))
    require(len(users) == len({r["poll"] for r in users}) == 42, "42 distinct poll addresses")
    return users, others


def result(node, tables, users, others):
    used = {u["symbol"] for u in users}
    require({u["vtable"] for u in users} == set(range(0x6442720, 0x6442DC0, 32)) - {o[0] for o in others},
            "drop partition")
    require(len(used) == 27, "distinct compiled poll witnesses")
    for user in users:
        row = tables[user["symbol"]]
        require(row["poll_sha256"] == user["poll_sha256"], "unlinked poll digest")
        require(row["layout"] == user["layout"], "frame layout")
        require(not row["fields"], "no drop relocations")
    bodies = {bytes.fromhex(tables[s]["body"]) for s in used}
    require(len(bodies) == 1, "all drop sections agree")
    body, = bodies
    end = node.fdes[START]
    target = node.read(START, end - START)
    require(body == target and len(body) == 1, "full raw FDE")
    control, = [s for s in tables if "control" in s]
    negative = tables[control]
    require("control" in control and negative["layout"] == [32, 8]
            and any(u["layout"] == negative["layout"] for u in users)
            and len(bytes.fromhex(negative["body"])) == 30 and negative["fields"], "String control")
    record = dict(id="node115-i3921-info-inner-drop-29ec2e0", start=START, end=end,
                  source_offset=0, source_body_sha256=sha(body), target_sha256=sha(target),
                  relocations=[], comparison=elf.compare(body, target, []),
                  drop_symbols=sorted({tables[s]["drop"] for s in used}), users=users)
    return dict(work_item=HERE.name, component="info-api", target=dict(path=elf.NODE, sha256=elf.SHA),
                sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in INPUTS.values()},
                rustc=subprocess.check_output(RUSTC[:2] + ["--version"], text=True).strip(),
                records=[record], excluded_vtables=others, owned_control=negative), body


def controls(node, tables, users, others):
    wrong = copy.deepcopy(users)
    wrong[0]["vtable"] = others[0][0]
    try:
        result(node, tables, wrong, others)
    except ValueError:
        print("rejected neighboring destructor")
    else:
        raise AssertionError("incorrect vtable accepted")
    for label, key, value in (("poll section", "poll_sha256", "0" * 64), ("alignment", "layout", [32, 4]),
                              ("frame size", "layout", [40, 8]), ("opcode", "body", "cc"),
                              ("extent", "body", "c3c3"), ("invented mask", "fields", [[0, 2, -4]])):
        bad = copy.deepcopy(tables)
        bad[users[0]["symbol"]][key] = value
        try:
            result(node, bad, users, others)
        except ValueError:
            print("rejected", label)
        else:
            raise AssertionError(label)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--rebuild", action="store_true", help="explicit rebuild (also the default)")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    node = elf.Node()
    users, others = observations(node)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tables = compile_tables(Path(tmp))
    doc, body = result(node, tables, users, others)
    records, binary = HERE / "records.json", HERE / "bodies.bin"
    if args.generate:
        records.write_text(json.dumps(doc, indent=2) + "\n")
        binary.write_bytes(body)
    require(doc == json.loads(records.read_text(), object_pairs_hook=_strict_object_pairs_268_0134) and binary.read_bytes() == body, "replay")
    print(HERE.name, elf.SHA, doc["rustc"])
    if args.self_test:
        controls(node, tables, users, others)
    print("0x29ec2e0", doc["records"][0]["comparison"])
    print("owned String control: 32/8 frame, 30-byte destructor rejected")
    print("PASS 1 raw-equal FDE, 1 B, no masks, 42 vtables, 27 distinct compiled poll witnesses")


if __name__ == "__main__":
    main()
