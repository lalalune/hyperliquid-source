#!/usr/bin/env python3
"""RE-010. Direct and timed inner switches, including the non-relocatable exit."""
import argparse
from collections import Counter
import csv
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.parent / "RE-010-node115-dispatch-switches"
spec = importlib.util.spec_from_file_location("switches", PREVIOUS / "verify.py")
sw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sw)
require, digest = sw.require, sw.digest
FLAGS = sw.FLAGS + ["-Cllvm-args=--tail-merge-size=2"]
DISPATCH = sw.ROOT / "src/action-dispatch/src/dispatch.rs"
PINS = {
    DISPATCH: "c68155bf87ccae0402a0aa56ebfae228553ce22f545dc3be491973b58e9b5f04",
    PREVIOUS / "roots.rs": "c132067a46adc27cdadad1e8d4ec527b02805f7672a4c4a3e7bd863ee2d18869",
    PREVIOUS / "slots.rs": "6868db407edd2ea217508412125c3b17d99e6c9226b4a1998c60c57171427775",
    PREVIOUS / "cases.rs": "097641d10fb10d60d75072375760161ca0e231be860ea96a1cffdb9c9d35f922",
    PREVIOUS / "arms.tsv": "9e31c20fb184008b52c8a1f965976374d0c420c53b7a331f1cd187333019b24f",
    PREVIOUS / "verify.py": "faeab2d4a1c943aede779d81dd815a6d55cb59443dc375b39be53eda592eb926",
    PREVIOUS / "records.json": "0365cf2fa8f1a8caf099a823f542a1830116014030dbf2224e6b9ac72c8228a4",
}


def build(path, tests):
    for source in (DISPATCH, PREVIOUS / "roots.rs", PREVIOUS / "slots.rs", PREVIOUS / "cases.rs"):
        shutil.copyfile(source, path / source.name)
        if source.name != "cases.rs":
            subprocess.run(["patch", "--batch", "-F0", "-p1", "-i", HERE / (source.name + ".patch")],
                           cwd=path, check=True)
    subprocess.run(["rustc", *FLAGS, "--crate-type=rlib", "slots.rs", "-o", "libslots.rlib"],
                   cwd=path, check=True)
    args = ["rustc", *FLAGS, "--extern", "slots=libslots.rlib", "roots.rs"]
    subprocess.run([*args, "--crate-type=bin", "--emit=obj", "-o", "roots.o"], cwd=path, check=True)
    if tests:
        subprocess.run([*args, "--test", "-o", "cases"], cwd=path, check=True)
        subprocess.run(["./cases", "--test-threads=1"], cwd=path, check=True)
    return sw.Object((path / "roots.o").read_bytes())


def operands(target, base, relocs):
    fields = {}
    recursive = []
    for ins in sw.decode(target, base).values():
        if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str):
            dest = sw.dest(ins)
            off = ins.address + ins.size - 4 - base
            if dest == base and ins.bytes[0] == 0xe8:
                recursive.append(off)
            else:
                kind = 2 if ins.mnemonic == "lea" else (9 if ins.bytes[0] == 0xff else 4)
                fields[off] = (kind, dest)
    require(len(recursive) == 1 and len(fields) == len(relocs) == 98, "reference count")
    require(fields == {r["offset"]: (r["kind"], int(r["target_va"], 0)) for r in relocs},
            "reference binding")
    return recursive[0]


def success(code, pc):
    """Only the two final instructions up to the common result store."""
    first = code[pc]
    require((first.mnemonic, first.op_str) == ("mov", "al, 0xe"), "success tag")
    jump = code[pc + first.size]
    require(jump.mnemonic == "jmp", "missing join")
    store = code[int(jump.op_str, 0)]
    require((store.mnemonic, store.op_str) == ("mov", "byte ptr [rsp + 0x70], al"), "store")
    return store.address


def exits(body, target, base, calls, differences):
    """The machine branch itself remains part of the raw and non-relocation comparisons."""
    binary = sw.decode(target, base)
    rebuilt = sw.decode(body, base)
    pc = calls[75]
    call = binary[pc]
    pc += call.size
    for mnemonic, operand in (("cmp", "word ptr [rsp], 0x1a2"), ("jne", None)):
        ins = binary[pc]
        require(ins.mnemonic == mnemonic and (operand is None or ins.op_str == operand), "result check")
        require(ins.bytes == rebuilt[pc].bytes, "different result check")
        pc += ins.size
    def after(index):
        return calls[index] + binary[calls[index]].size
    for code, arm in ((binary, 63), (rebuilt, 64)):
        require(code[pc].mnemonic == "jmp" and int(code[pc].op_str, 0) == after(arm), "success edge")
    joins = {success(code, after(i)) for i in (63, 64) for code in (binary, rebuilt)}
    require(len(joins) == 1, "different join")
    require(differences == [pc - base + 1, pc - base + 2], "unexpected unmasked differences")
    return dict(site=hex(pc), target_destination=hex(after(63)), source_destination_at_base=hex(after(64)),
                target_operand=binary[pc].bytes[1:].hex(), source_operand=rebuilt[pc].bytes[1:].hex(),
                common_store=hex(joins.pop()))


def reject(check, expected):
    try:
        check()
    except ValueError as ex:
        require(str(ex) == expected, f"unexpected rejection: {ex}")
        return
    raise ValueError(f"accepted mutation: {expected}")


def flipped(data, offset):
    out = bytearray(data)
    out[offset] ^= 1
    return bytes(out)


def measure(node, obj, second, old, rows, offset):
    name = old["name"]
    base, table, size = sw.SWITCHES[name]
    start, end = node.exact_fde(base)
    require((start, end) == (base, base + size), "FDE")
    symbol, body, jumps, relocs = obj.function(name)
    require((symbol, body, jumps, relocs) == second.function(name), "unstable build")
    require(len(body) == size == old["source_bytes"] + 120, "scope")
    pos = node.offset(base)
    target = node.blob[pos:pos + size]
    require(digest(target) == old["target_body_sha256"], "target body")
    offsets = struct.unpack_from("<92i", node.blob, node.offset(table))
    require(len(set(jumps)) == 92 and jumps == [table + x - base for x in offsets], "arm table")
    bindings = {(r["method"], r["kind"]): r["target_va"] for r in old["relocations"]}
    require(Counter((r["method"], r["kind"]) for r in old["relocations"]) ==
            Counter((r["method"], r["kind"]) for r in relocs), "changed externals")
    for ref in relocs:
        ref["target_va"] = bindings[ref["method"], ref["kind"]]
    recursive = operands(target, base, relocs)
    require(body[recursive - 1:recursive + 4] == target[recursive - 1:recursive + 4], "recursion")
    literal = int(bindings["reassess_data", 2], 0)
    require(struct.unpack_from("<III", node.blob, node.offset(literal)) == (0xf6401a, 0, 0), "literal")
    code, rebuilt = sw.decode(target, base), sw.decode(body, 0)
    calls = {}
    refs = {r["offset"]: r for r in relocs}
    slots = {}
    require([int(r["index"]) for r in rows] == list(range(92)), "previous order")
    for i, (row, arm) in enumerate(zip(rows, jumps)):
        require(base + arm == int(row["arm_va"], 0), "changed arm")
        native, bypass, args, skip = sw.walk(code, base + arm)
        rust, bypass2, args2, skip2 = sw.walk(rebuilt, arm)
        require(bypass == bypass2 == (i in (0, 61, 63, 64, 75)), "wrong guards")
        for a, b in [(args, args2), (skip, skip2)]:
            require(sw.preparation(a, i, False) == sw.preparation(b, i, False), "arm setup")
        require((native is None) == (rust is None) == (i == 0), "missing callee")
        if not i:
            continue
        calls[i] = native.address
        require(base + rust.address == native.address == int(row["call_va"], 0), "arm call")
        dest = sw.dest(native)
        if i == 52:
            require(dest == base and sw.dest(rust) == 0, "self")
        else:
            require(refs[rust.address + rust.size - 4]["method"] == row["source_method"], "method")
        if native.bytes[:2] == b"\xff\x15":
            require(int(row["slot_va"], 0) == dest, "slot")
            slots[hex(dest)] = hex(node.relative()[dest])
            dest = node.relative()[dest]
        require(dest == int(row["callee_va"], 0), "resolved handler")
        node.exact_fde(dest)
    metric = sw.compare(body, target, relocs)
    delta = metric["non_relocation_difference_offsets"]
    exit_record = exits(body, target, base, calls, delta)
    for ref in relocs:
        changed = flipped(target, ref["offset"])
        reject(lambda: operands(changed, base, relocs), "reference binding")
    reject(lambda: exits(flipped(body, delta[0]), target, base, calls, delta), "success edge")
    for index in (63, 64):
        tag = calls[index] - base + code[calls[index]].size + 1
        reject(lambda: exits(flipped(body, tag), target, base, calls, delta), "success tag")
    for loc in [0, recursive, size - 6]:
        require(sw.compare(flipped(body, loc), target, relocs)["non_relocation_difference_offsets"]
                == sorted([loc, *delta]), "unmasked control")
    print(name, size, "bytes,", len(jumps), "arms,", len(relocs), "operands,", metric["raw_equal_bytes"],
          "raw equal,", metric["equal_non_relocation_bytes"], "of", metric["non_relocation_bytes"],
          "unmasked equal,", len(relocs) + 6, "controls")
    print(name, "unmatched", exit_record)
    return dict(name=name, start=base, end=end, file_offset=pos, table=table, arm_offsets=jumps,
                linked_slots=slots, source_symbol=symbol, source_offset=offset, source_bytes=size,
                target_body_sha256=digest(target), source_body_sha256=digest(body), relocations=relocs,
                recursive_operand_offset=recursive, comparison=metric, exit=exit_record,
                mutation_controls=len(relocs) + 6), body


def run(write):
    node = sw.read_target(sw.NODE.read_bytes())
    for path, pin in PINS.items():
        require(digest(path.read_bytes()) == pin, str(path))
    print("#115", sw.SHA, flush=True)
    prior = json.loads((PREVIOUS / "records.json").read_bytes())
    with (PREVIOUS / "arms.tsv").open() as f:
        arms = list(csv.DictReader(f, delimiter="\t"))
    with tempfile.TemporaryDirectory(dir=sw.ROOT / "work") as first, \
            tempfile.TemporaryDirectory(dir=sw.ROOT / "work") as second:
        left, right = build(Path(first), True), build(Path(second), False)
    raw, records = bytearray(), []
    for old in prior["records"][1:]:
        record, body = measure(node, left, right, old, [r for r in arms if r["switch"] == old["name"]],
                               len(raw))
        records.append(record)
        raw.extend(body)
    packet = dict(target_sha256=sw.SHA, flags=FLAGS, capstone=sw.capstone.__version__,
                  rustc=subprocess.check_output(["rustc", "-Vv"], text=True).splitlines(), records=records)
    for name, data in [("records.json", json.dumps(packet, indent=2) + "\n"),
                       ("rebuilt.hex", "".join(raw[i:i+64].hex() + "\n" for i in range(0, len(raw), 64)))]:
        if write:
            (HERE / name).write_text(data)
        else:
            require((HERE / name).read_text() == data, name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    run(parser.parse_args().write)
