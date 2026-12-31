#!/usr/bin/env python3
"""Check three central wrapper exits against #115 under two LLVM branch optimizations."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXTRA = ["-Cllvm-args=--tail-dup-size=1", "-Cllvm-args=--tail-merge-size=1"]


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def load(name):
    path = HERE.parent / ("RE-010-node115-" + name) / "verify.py"
    spec = importlib.util.spec_from_file_location("exits_" + name.replace("-", "_"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


batch = load("batch-handlers")
asset = load("asset-and-vault-handlers")
evm = load("evm-handlers")
d = batch.d
require = d.require
ROUTES = {2: (batch, "route_2", 0x2c12050, 1595),
          90: (asset, "outcome_deploy", 0x2c15b40, 1233),
          65: (evm, ("ad_val_ref", "route_65"), 0x2c1d590, 1211)}


def comparison_inputs(mod):
    prior = json.loads((mod.HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
    require(prior["target_sha256"] == d.SHA and prior["flags"] == mod.FLAGS
            and prior["cargo"] == mod.CARGO, "baseline options")
    require(prior["harness_sha256"] == {p: d.digest((mod.BASE / p).read_bytes())
                                        for p in mod.INPUTS}, "admission harness")
    if mod is batch:
        require(prior["inner_flags"] == batch.INNER, "inner flags")
    if mod in (batch, evm):
        require(prior["source_sha256"] == {p: d.digest(b) for p, b in mod.inputs().items()},
                "wrapper source")
    else:
        require(prior["compiled_source_sha256"] == d.digest(asset.sources().encode())
                and prior["key_source_sha256"] == d.digest(asset.KEYS.read_bytes()), "asset source")
    return prior


def options(mod):
    return ["-Cllvm-args=--disable-branch-fold"] if mod is evm else EXTRA


def pair(mod, name, deps, original):
    # Use the existing build functions, including their ELF symbol and section checks.
    baseline = mod.compile_handlers(deps)[name]
    require(baseline == original, "previous build no longer reproduces")
    initial = mod.FLAGS
    try:
        mod.FLAGS = initial + options(mod)
        return mod.compile_handlers(deps)[name]
    finally:
        mod.FLAGS = initial


def edges(index, code):
    ops = d.decode(code, 0)
    if index == 65:
        require(evm.edges(code) == (0x270, 0x1b5), "prior-key edges")
        expected = {0x1a7: "jne 0x1b5", 0x1a9: "jmp 0x270"}
    elif index == 2:
        expected = {0x227: "je 0x4be", 0x22d: "jmp 0x237",
                    0x237: "mov rax, qword ptr [rsp + 0x28]",
                    0x4be: "mov word ptr [rbx + 0x10], 0x120"}
    else:
        expected = {0x438: "jmp 0x263", 0x263: "mov byte ptr [rbx], 0xf",
                    0x266: "jmp 0x473", 0x473: "mov rax, rbx"}
    require(all(at in ops and ops[at].mnemonic + " " + ops[at].op_str == op
                for at, op in expected.items()), "exit instructions")
    return {hex(at): op for at, op in expected.items()}


def check(index, original, rebuilt, target, old):
    mod, _, start, size = ROUTES[index]
    base_sym, previous, base_fields = original
    symbol, source, fields = rebuilt
    require(len(previous) == len(source) == len(target) == size, "extent")
    require(symbol == base_sym and fields == base_fields, "changed symbol or relocation")
    # The original checks resolve every linked operand, including indirect and data fields.
    if index == 65:
        prior = mod.check("ad_val_ref", "central", index, start, previous, target, fields, {})
        expected = [a for _, _, a in mod.expected("ad_val_ref", "central", index)]
    elif index == 2:
        prior = mod.check(index, start, previous, target, fields, {})
        expected = [a for _, _, a in mod.expected(index)]
    else:
        prior = mod.check(index, old["name"], start, previous, target, fields, 0x283c2d0)
        expected = mod.destinations(index, 0x283c2d0)
    require(prior == old["comparison"] and old["linked_operands"] == expected, "baseline comparison")
    changes = [i for i, (x, y) in enumerate(zip(previous, source, strict=True)) if x != y]
    require(changes == prior["non_relocation_difference_offsets"], "compiler delta")
    require(edges(index, source) == edges(index, target), "exit flow")
    metrics = d.compare(source, target, fields)
    require(metrics["relocation_qualified"], "non-relocation difference")
    return metrics, changes


def verify(write=False, rebuild=False, deps=None):
    image = d.read_target(d.NODE.read_bytes())
    central = d.previous("router")
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    build = write or rebuild or deps is not None
    if not build:
        stored = json.loads(record_path.read_text())["records"]
        data = bytes.fromhex(raw_path.read_text())
    raw, records, inputs = bytearray(), [], {}
    for i, (index, (mod, name, start, size)) in enumerate(ROUTES.items()):
        prior = comparison_inputs(mod)
        old, = [r for r in prior["records"] if r["index"] == index and r["start"] == start]
        require(image.exact_fde(start) == (start, start+size) == (old["start"], old["end"])
                and int(central[index]["handler_va"], 0) == start, "router binding")
        offset = image.offset(start)
        target = image.blob[offset:offset+size]
        prev = bytes.fromhex((mod.HERE / "rebuilt.hex").read_text())
        pos = old["source_offset"]
        previous = prev[pos:pos+size]
        require(d.digest(previous) == old["source_body_sha256"]
                and d.digest(target) == old["target_body_sha256"], "baseline bodies")
        for file in ("records.json", "rebuilt.hex", "verify.py"):
            inputs[mod.HERE.name + "/" + file] = d.digest((mod.HERE / file).read_bytes())
        original = old["source_symbol"], previous, old["relocations"]
        if build:
            rebuilt = pair(mod, name, deps, original)
        else:
            row = stored[i]
            rebuilt = row["source_symbol"], data[len(raw):len(raw)+size], row["relocations"]
        symbol, source, fields = rebuilt
        metrics, changes = check(index, original, rebuilt, target, old)
        records.append(dict(index=index, name=old["name"], start=start, end=start+size,
                            flags=mod.FLAGS + options(mod), file_offset=offset,
                            target_body_sha256=d.digest(target),
                            source_symbol=symbol, source_body_sha256=d.digest(source),
                            source_offset=len(raw), source_bytes=size, relocations=fields,
                            linked_operands=old["linked_operands"], exits=edges(index, source),
                            previous_sha256=d.digest(previous), changed_offsets=changes,
                            comparison=metrics))
        raw.extend(source)
        print(index, hex(start), len(changes), "changed, raw", metrics["raw_equal_bytes"], "/", size,
              "outside fields", metrics["non_relocation_bytes"], "fields", len(fields))
    packet = dict(target_sha256=d.SHA, capstone=d.capstone.__version__, inputs=inputs,
                  inner_flags=batch.INNER, cargo=batch.CARGO,
                  records=records)
    for path, text in [(record_path, json.dumps(packet, indent=2) + "\n"),
                       (raw_path, "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64)) + "\n")]:
        if write:
            path.write_text(text)
        else:
            require(path.read_text() == text, f"{path.name} differs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--deps", type=Path)
    args = parser.parse_args()
    verify(args.write, args.rebuild, args.deps)
