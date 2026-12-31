"""RE-010. Rebuild and bind the signed exchange scaler against node #115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/wide-cargo"
MANIFEST = HERE.parent / "RE-002-node115-thinlto-wave3-census/w3cs/Cargo.toml"
PREVIOUS = HERE.parent / "RE-010-node115-exchange-transitions/wide.rs"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, require
from census import object_functions
from compare import object_operands
import token_decimal_scaling_115 as native

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, ENTRY_SLOT = 0x434f910, 0x434fad5, 0x64e7ec0
MUL, DIV, DIV_SLOT = 0x43be790, 0x144dde0, 0x64dfb80
FIELDS = ((0xe3, 4, MUL, MUL, '7product17h'), (0x171, 9, DIV_SLOT, DIV, '14div_rem_by_ref17h'))


def build(name, src):
    out = WORK / name
    out.mkdir(parents=True, exist_ok=True)
    lib = WORK / "release"
    rustc = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
             "-Ccodegen-units=1", "--extern", f"ruint={lib}/libruint.rlib", "-L", f"dependency={lib}/deps"]
    subprocess.run([*rustc, "--crate-type=rlib", "--emit=obj,link", src, "--out-dir", out],
                   cwd=ROOT, check=True)
    if name == "first":
        subprocess.run([*rustc, "--extern", f"wide={out}/libwide.rlib", HERE / "compare.rs",
                        "-o", out / "compare"], cwd=ROOT, check=True)
    data = (out / "wide.o").read_bytes()
    funcs = {s: body for names, body, _ in object_functions(data) for s in names}
    symbol, = [s for s in funcs if '7convert17h' in s]
    helpers = {}
    for _, _, _, va, label in FIELDS:
        key, = [s for s in funcs if label in s]
        helpers[va] = key, funcs[key]
    return funcs[symbol], object_operands(data, symbol), helpers


def bind(linked, slots, body, operands, helpers):
    masks, calls = [], []
    require(len(linked) == len(body) == END - START, "extent")
    require(slots[ENTRY_SLOT] == START, "entry")
    for (off, kind, addend, symbol, local), (at, how, dest, va, _) in zip(operands, FIELDS, strict=True):
        key, helper = helpers[va]
        require((off, kind, addend) == (at, how, -4), "operand")
        require(local == helper and (symbol == key or (kind == 4 and not symbol)), "source helper")
        insn = b'\xe8' if kind == 4 else b'\xff\x15'
        require(linked[off-len(insn):off] == insn, "opcode")
        require(START + off + 4 + struct.unpack_from("<i", linked, off)[0] == dest, "call displacement")
        if kind == 9:
            require(slots[dest] == va, "callee")
        calls.append(dict(site=hex(START + off - len(insn)), destination=hex(dest), callee=hex(va),
                          probe="product" if va == MUL else "ruint::div_rem_by_ref",
                          probe_bytes=len(helper), probe_body_sha256=digest(helper)))
        masks.append(dict(offset=off, kind=kind, addend=addend, width=4))
    result = compare(body, linked, masks)
    require(result["relocation_qualified"], "instructions")
    return masks, calls, result


def controls(linked, slots, body, ops, helpers):
    rejected = {}
    def check(key, why, **args):
        inputs = dict(linked=linked, slots=slots, body=body, operands=ops, helpers=helpers)
        try:
            bind(**(inputs | args))
        except ValueError as exc:
            require(str(exc) == why, "unexpected rejection " + key)
            rejected[key] = why
        else:
            raise ValueError("missed " + key)
    for off in [0x06, 0x15, 0x58, 0x90, 0xd0, 0xe2, 0xe3, 0x16f, 0x171, 0x187, 0x1a8, 0x1ae, 0x1c1]:
        bad = bytearray(linked)
        bad[off] ^= 1
        reason = ("call displacement" if off in (0xe3, 0x171) else
                  "opcode" if off in (0xe2, 0x16f) else "instructions")
        check(hex(off), reason, linked=bad)
    check("entry", "entry", slots=slots | {ENTRY_SLOT: START+1})
    check("slot", "callee", slots=slots | {DIV_SLOT: DIV+1})
    check("referent", "source helper", operands=[(*ops[0][:4], ops[1][4]), ops[1]])
    check("kind", "operand", operands=[(0xe3, 9, *ops[0][2:]), ops[1]])
    check("previous length", "extent", body=body[:-1])
    return rejected


def differential(image):
    from random import Random
    rng = Random(115)
    rows = []
    bound = native.SIGNED_BOUND
    for exp in range(-128, 128):
        values = [0, 1, bound-1, bound, native.U64, 1 << 64, 1 << 128, 1 << 192,
                  native.U256, rng.getrandbits(256)]
        if abs(exp) < 20:
            f = 10 ** abs(exp)
            edge = bound*f if exp >= 0 else (bound + f - 1)//f
            values.extend(x for x in (edge-1, edge, edge+1, native.U256//f, native.U256//f+1)
                          if x <= native.U256)
        rows.extend(dict(kind="scaler", exp=exp, value=n) for n in dict.fromkeys(values))
    inputs = [" ".join(map(str, (r["exp"], *native.words(r["value"])))) for r in rows]
    buf = ("\n".join(inputs)+"\n").encode()
    output = subprocess.check_output([WORK / "first/compare"], input=buf)
    oracle = native.cpu.Image(image.blob)
    answers, stats = [], Counter()
    for row, line in zip(rows, output.decode().splitlines(), strict=True):
        result, _, _ = native.execute(oracle, row)
        answer = str(result[2]) if result[1] else 'none'
        require(line == answer, f"mismatch at {row}")
        answers.append(answer)
        stats["accepted" if result[1] else "refused"] += 1
    expected = ("\n".join(answers)+"\n").encode()
    for k, data in [("cases", buf), ("target", expected), ("rust", output)]:
        (WORK / (k + ".txt")).write_bytes(data)
    return dict(cases=len(rows), counts=stats, input_sha256=digest(buf),
                target_sha256=digest(expected), rust_sha256=digest(output), mismatches=0)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image(expected=TARGET)
    slots = {k: image.relative()[k] for k in [ENTRY_SLOT, DIV_SLOT]}
    def target(va):
        start, end = image.exact_fde(va)
        require(start == va and end-start == native.SIZES[va], "FDE")
        off = image.offset(start)
        return image.blob[off:off+end-start]
    linked = target(START)
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", MANIFEST, "-p", "ruint@1.21.1",
                    "--release", "--locked", "--offline", "--target-dir", WORK, "-j3"],
                   check=True, cwd=ROOT)
    body, ops, helpers = build("first", HERE / "wide.rs")
    require((body, ops, helpers) == build("second", HERE / "wide.rs"), "rebuild")
    masks, bindings, result = bind(linked, slots, body, ops, helpers)
    for b in bindings:
        real = target(int(b["callee"], 16))
        b.update(target_bytes=len(real), target_body_sha256=digest(real), helper_equal=False)
        require(len(real) != b["probe_bytes"], "re-evaluate helper")
    prior, _, _ = build("earlier", PREVIOUS)
    require(len(prior) == 452 and prior != body, "earlier negative")
    record = dict(start=START, end=END, target_body_sha256=digest(linked), target_hex=linked.hex(),
                  source_offset=0, source_body_sha256=digest(body), bindings=bindings,
                  relocations=masks, comparison=result)
    proof = dict(target_sha256=TARGET, records=[record], entry_slot=hex(ENTRY_SLOT),
                 earlier=dict(bytes=len(prior), sha256=digest(prior), raw=prior.hex()),
                 corruptions_rejected=controls(linked, slots, body, ops, helpers))
    print("Two builds agree", result, flush=True)
    print("Rejected", len(proof["corruptions_rejected"]), "mutations. Earlier size", len(prior), flush=True)
    results = differential(image)
    print("Return values only", results)
    for name, data in (("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", body.hex()),
                       ("differential.json", json.dumps(results, indent=2, sort_keys=True))):
        if args.save:
            (HERE / name).write_text(data+"\n")
        require((HERE / name).read_text() == data+"\n", "archive differs: "+name)


if __name__ == "__main__":
    main()
