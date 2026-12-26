"""Offline structural comparison for the catch-up selector. No aligned byte credit."""
import argparse

import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

VA, END = 0x2D25620, 0x2D275C3
CALLER = 0x2D24ED9
STEPS = (0x2666C80, 0x2666CD0)
TREE = 0x239A3D0
NATIVE = {0x2BB37C0: "raw", 0x22ED1F0: "save", 0x452AAB0: "link", 0x2C7D760: "visor",
          TREE: "back", STEPS[0]: "step", STEPS[1]: "step", 0x2DD1B80: "split", 0x2DD0B50: "split"}
COMPILED = {"3raw17h": "raw", "4save17h": "save", "11link_digest17h": "link",
            "5visor17h": "visor", "6l1iter4back17h": "back", "6engine4step17h": "step",
            "9split_off17h": "split"}
ORDER = ["raw", *(["back"] * 5), *(["step"] * 45), "split", "save", "link", "visor",
         *(["back"] * 4), *(["step"] * 46), "split"]


def require(ok, label):
    if not ok:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unpack(objects):
    return {name: (bytes.fromhex(rec["body"]), rec["fields"]) for name, rec in objects.items()}


def decode(body, start):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    instructions = list(decoder.disasm(body, start))
    require(sum(i.size for i in instructions) == len(body), "incomplete decode")
    return instructions


def analyze(body, fields=None):
    native = fields is None
    base = VA if native else 0
    instructions = decode(body, base)
    offsets = {i.address for i in instructions}
    calls, selected, groups = [], [], []
    reloc = {}
    if not native:
        end = 0
        for at, kind, add, symbol in fields:
            require(end <= at <= len(body) - 4 and body[at:at + 4] == bytes(4), "object field")
            require(kind in (2, 4, 9) and add == -4, "object relocation")
            reloc[at] = (kind, symbol)
            end = at + 4
    for j, ins in enumerate(instructions):
        if ins.mnemonic != "call":
            continue
        calls.append(ins.address)
        if ins.bytes[0] != 0xe8:
            continue
        pc = ins.address
        if native:
            destination = int(ins.op_str, 16)
            role = NATIVE.get(destination)
        else:
            require(pc + 1 in reloc and reloc[pc + 1][0] == 4, "direct call relocation")
            destination = reloc[pc + 1][1]
            roles = [v for k, v in COMPILED.items() if k in destination]
            require(len(roles) <= 1, "ambiguous call")
            role = roles[0] if roles else None
        if not role:
            continue
        selected.append((pc, role, destination))
        if role != "step":
            continue
        before, test, branch = instructions[j - 1], instructions[j + 1], instructions[j + 2]
        require((before.mnemonic, before.op_str) == ("mov", "rdi, rsp"), "iterator argument")
        require((test.mnemonic, test.op_str) == ("test", "rax, rax") and branch.mnemonic == "je", "missing exit")
        exit_pc = int(branch.op_str, 16)
        require(exit_pc in offsets and exit_pc > pc, "invalid exit")
        if not groups or groups[-1]["destination"] != destination:
            groups.append(dict(destination=destination, first=pc, exit=exit_pc, jumps=[]))
        group = groups[-1]
        require(group["exit"] == exit_pc, "split missing exit")
        group["last"] = pc
        group["jumps"].append(branch.size)
    runs = []
    for pc, role, dest in selected:
        if runs and runs[-1]["role"] == role and runs[-1]["destination"] == dest:
            runs[-1]["count"] += 1
        else:
            runs.append(dict(pc=pc, role=role, destination=dest, count=1))
    for group in groups:
        group["count"] = len(group["jumps"])
        group["near"] = group["jumps"].count(6)
        group["short"] = group["jumps"].count(2)
        require(group["near"] + group["short"] == group["count"], "branch width")
        del group["jumps"]
    return dict(size=len(body), sha256=sha(body), instructions=len(instructions), calls=len(calls),
                selected=runs, iterators=groups)


def validate(report, native):
    require([r["role"] for r in report["selected"] for _ in range(r["count"])] == ORDER, "effect order")
    groups = report["iterators"]
    require([g["count"] for g in groups] == [45, 46], "history split")
    if native:
        require([g["destination"] for g in groups] == list(STEPS), "history targets")
        require([g["exit"] for g in groups] == [0x2D262AC, 0x2D2701C], "history exits")
        require([r["destination"] for r in report["selected"] if r["role"] == "split"]
                == [0x2DD1B80, 0x2DD0B50], "history split callees")


def helper_checks(target, functions, compiled):
    results = []
    for group, start in zip(compiled["iterators"], STEPS, strict=True):
        body, fields = functions[group["destination"]]
        require(len(body) == target.fdes[start]["end"] - start == 74, "iterator extent")
        require(len(fields) == 1 and fields[0][:3] == [5, 4, -4] and "6l1iter4back17h" in fields[0][3],
                "iterator edge")
        require(body[5:9] == bytes(4), "iterator placeholder")
        other, refs = functions[fields[0][3]]
        require(other == b"\xe9" + bytes(4) and len(refs) == 1 and refs[0][:3] == [1, 4, -4]
                and "9next_back17h" in refs[0][3], "tree boundary")
        placed = body[:5] + struct.pack("<i", TREE - start - 9) + body[9:]
        require(placed == target.body(start, 74), "iterator bytes")
        results.append(dict(start=start, body_sha256=sha(body), placed_sha256=sha(placed)))
    return results


def report(target, functions):
    require(target.fdes[VA]["end"] == END and target.fdes[VA]["fde"] == 0x119BD3C, "selector FDE")
    caller = target.body(CALLER, 5)
    require(caller[0] == 0xe8 and CALLER + 5 + struct.unpack_from("<i", caller, 1)[0] == VA, "selector caller")
    native = analyze(target.body(VA, END - VA))
    validate(native, True)
    name, = [k for k in functions if "8selector17h" in k]
    body, fields = functions[name]
    compiled = analyze(body, fields)
    validate(compiled, False)
    helpers = helper_checks(target, functions, compiled)
    require(len(body) != END - VA, "recheck aligned body")
    return dict(target_sha256=uc.SHA256, start=VA, end=END, caller=CALLER, compiler_symbol=name,
                target=native, compiler=compiled, helpers=helpers, comparison_mode="extent-mismatch",
                aligned_bytes=None), body


def encode(doc):
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def pack(functions):
    name, = [k for k in functions if "8selector17h" in k]
    return {k: dict(fields=fields, body=body.hex() if k != name else None)
            for k, (body, fields) in functions.items()}


def load_saved():
    doc = json.loads((HERE / "objects.json").read_bytes())
    name, = [k for k in doc if "8selector17h" in k]
    require(doc[name]["body"] is None, "selector stored separately")
    doc[name]["body"] = (HERE / "selector.bin").read_bytes().hex()
    return unpack(doc)


def signature(functions):
    name, = [k for k in functions if "8selector17h" in k]
    body, fields = functions[name]
    data = analyze(body, fields)
    positions = [off - 1 for off, kind, _, sym in fields if kind == 4 and "L1Map" in sym and "6insert17h" in sym]
    return dict(size=len(body), sha256=sha(body), calls=data["calls"], instructions=data["instructions"],
                steps=[g["count"] for g in data["iterators"]], separate_map_inserts=positions)


def controls(build):
    answer = {}
    for name, settings in [("outlined", {"inline": False}), ("short", {"keep": 49}), ("swapped", {"raw": 4, "linked": 5})]:
        functions = build.compile_case(**settings)
        summary = signature(functions)
        symbol, = [k for k in functions if "8selector17h" in k]
        compiled = analyze(*functions[symbol])
        if name == "outlined":
            validate(compiled, False)
            require(len(summary["separate_map_inserts"]) == 2, "outlined insert control")
        else:
            try:
                validate(compiled, False)
            except ValueError as exc:
                require(str(exc) == "effect order", "unexpected rejection")
            else:
                raise ValueError("wrong retention accepted")
        answer[name] = summary
    return answer


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    if args.rebuild:
        import build
        functions = build.compile_case()
        require(functions == build.compile_case(), "nondeterministic objects")
        variants = controls(build)
    else:
        functions = load_saved()
        variants = json.loads((HERE / "controls.json").read_bytes())
    require(not signature(functions)["separate_map_inserts"], "out-of-line map insert")
    doc, body = report(uc.load_target(), functions)
    files = {"selector.bin": body, "objects.json": encode(pack(functions)), "records.json": encode(doc),
             "controls.json": encode(variants)}
    if args.stdout:
        require(args.rebuild, "rebuild required")
        print(json.dumps({name: raw.hex() for name, raw in files.items()}))
        return
    for name, data in files.items():
        require(data == (HERE / name).read_bytes(), "changed " + name)
    print(f"0x{VA:x}: {len(body)} vs {END-VA} bytes, 45 + 46 iterator calls, two 74-byte helpers, extent mismatch")


if __name__ == "__main__":
    main()
