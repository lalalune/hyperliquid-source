"""Verify the outcome registry predicate, stake arm and address search for node #115."""
from collections import Counter
from pathlib import Path
import argparse
import json
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
import x86_115 as x
from byte_progress import compare, digest, require
from census import ar_members, object_functions
from compare import object_operands

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
STAKE, VALIDATE, SEARCH = 0x2c58c70, 0x420e470, 0x4554ae0
DROP, CLEAN, SLOT = 0x42320d0, 0x3d08df0, 0x64dfb50
OWNER = x.HEAP_BASE
MAP, USER, OUT, ROWS = OWNER+0x218, OWNER+0x1000, OWNER+0x1100, OWNER+0x2000
CALLS = [68, 224, 266, 365, 408]


def blob(image, at, size):
    offset = image.offset(at)
    return image.blob[offset:offset+size]


def anchors(image):
    entries = {}
    for start in [STAKE, VALIDATE, SEARCH, DROP, CLEAN]:
        _, end = image.exact_fde(start)
        code = x.decode_range(image, start, end)
        entries[hex(start)] = dict(end=hex(end), instructions=len(code), sha256=digest(blob(image, start, end-start)))
    for at, dest in [(0x2c58ddf, VALIDATE), (0x2c58df6, CLEAN), (0x420e5af, SEARCH),
                     (0x420e610, DROP), (0x420e63d, DROP)]:
        call = blob(image, at, 5)
        require(call[0] == 0xe8 and at+5+struct.unpack_from("<i", call, 1)[0] == dest, "direct call")
    slot, = [r for r in image.relocations() if r[0] == SLOT]
    _, how, addend, index = slot
    offset = image.named[".dynsym"]["offset"] + index * 24
    sym = struct.unpack_from("<I", image.blob, offset)[0]
    name = image.named[".dynstr"]["offset"] + sym
    require((how, addend, image.blob[name:name+7]) == (6, 0, b'memcmp\0'), "import")
    require(0x420e4e4 + struct.unpack("<i", blob(image, 0x420e4e0, 4))[0] == SLOT, "tree compare")
    require(blob(image, 0x7c8a97, 53) == b"not an outcome deployernot an active outcome deployer", "messages")
    return entries


def build():
    lib = WORK / "build/release"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j3",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", lib.parent], check=True, cwd=ROOT)
    library = lib / "libexchange.rlib"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", HERE / "compare.rs",
                    "--extern", f"exchange={library}", "-L", f"dependency={lib}/deps",
                    "-o", WORK / "deployer-compare"], check=True, cwd=ROOT)
    found = {}
    for name, obj in ar_members(library.read_bytes()):
        if not name.endswith(".o"):
            continue
        for names, data, _ in object_functions(obj):
            for symbol in names:
                if "22check_outcome_deployer17h" in symbol or "16binary_search_by17h" in symbol:
                    found[symbol] = data, object_operands(obj, symbol)
    (body, ops), = [v for s, v in found.items() if "22check_outcome_deployer17h" in s]
    target, = [s for _, kind, _, s, _ in ops if kind == 4 and "16binary_search_by17h" in s]
    return body, found[target]


def bind(code, ops, target):
    require(len(code) == len(target) == 455, "extent")
    masks = []
    for i, (at, kind, addend, symbol, _) in zip(CALLS, ops, strict=True):
        require((at, kind, addend, symbol) == (i, 9, -4, "memcmp"), "operand")
        require(target[i-2:i] == b'\xff\x15', "opcode")
        require(SEARCH+i+4+struct.unpack_from("<i", target, i)[0] == SLOT, "destination")
        masks.append(dict(offset=i, kind=kind, addend=addend, width=4))
    stats = compare(code, target, masks)
    require(stats["relocation_qualified"], "instruction")
    return masks, stats


def identity(image):
    validator, (code, ops) = build()
    require(image.exact_fde(SEARCH)[1] == SEARCH+455, "search extent")
    target = blob(image, SEARCH, 455)
    masks, stats = bind(code, ops, target)
    bad = {}
    for off in [0x10, 0x2a, 0x42, 0x94, 0xc3, 0xf4, 0x16a, *CALLS]:
        changed = bytearray(target)
        changed[off] ^= 1
        try:
            bind(code, ops, changed)
        except ValueError as exc:
            expected = "destination" if off in CALLS else "opcode" if off == 0x42 else "instruction"
            require(str(exc) == expected, "mutation reason")
            bad[hex(off)] = str(exc)
        else:
            raise ValueError("missed corruption")
    row = dict(start=SEARCH, end=SEARCH+455, source_offset=0, source_body_sha256=digest(code),
               target_body_sha256=digest(target), target_hex=target.hex(), relocations=masks,
               comparison=stats, memcmp_slot=hex(SLOT))
    _, end = image.exact_fde(VALIDATE)
    require(len(validator) != end-VALIDATE, "revisit full body")
    negative = dict(start=hex(VALIDATE), target_hex=blob(image, VALIDATE, end-VALIDATE).hex(),
                    source_hex=validator.hex(), source_bytes=len(validator), target_bytes=end-VALIDATE,
                    status="extent mismatch", masks=[])
    print("Search", stats, "Validator bytes", len(validator), end-VALIDATE, flush=True)
    return dict(target_sha256=TARGET, records=[row], mutations=bad, validator=negative), code


def key(number, off):
    return b'y'*off + number.to_bytes(2, "big") + b'y'*(18-off)


def configure(image, patches=None):
    m = x.Machine(image, patches)
    m.real = {VALIDATE, SEARCH, DROP, CLEAN}
    def compare_keys(cpu):
        a, b, n = [cpu.regs[i] for i in (x.RDI, x.RSI, x.RDX)]
        require(n == 20, "address size")
        left, right = cpu.memory.bytes_at(a, n), cpu.memory.bytes_at(b, n)
        cpu.regs[x.RAX] = int(left > right) - int(left < right)
    m.memory.statics[SLOT] = x.MARK_BASE+1
    m.slots[x.MARK_BASE+1] = compare_keys
    return m


def prepare(mem, case):
    kind, n, head, number, offset, active = case
    mem.reset(0x10000)
    mem.put_bytes(USER, key(number, offset))
    def fill(i, k, v):
        mem.put_bytes(k, key(2*i+1, offset))
        mem.write(v+0x4c, 1, active if number == 2*i+1 else i%2)
    if not kind:
        mem.put_bytes(MAP, struct.pack("<4Q", n, ROWS, head, n))
        for i in range(n):
            row = ROWS+((i+head) % n)*0x68
            fill(i, row, row+0x18)
    else:
        cursor = ROWS
        index = 0
        def node(depth, length):
            nonlocal cursor, index
            at = cursor
            cursor += 0x500
            mem.write(at+0x456, 2, length)
            for i in range(length+1):
                if depth:
                    mem.write(at+0x458+8*i, 8, node(depth-1, 5))
                if i < length:
                    fill(index, at+0x378+20*i, at+80*i)
                    index += 1
            return at
        depth = kind-1
        length = (n+1)//(6**depth)-1
        require(0 <= length <= 11, "tree dimensions")
        root = node(depth, length) if n else 0
        require(index == n and cursor <= OWNER+0x10000, "tree length")
        mem.put_bytes(MAP, struct.pack("<5Q", 1 << 63, root, depth, n, 0))


def evaluate(m, case):
    mem = m.memory
    prepare(mem, case)
    before = mem.bytes_at(MAP, 32), mem.bytes_at(ROWS, 0xe000)
    ptr = m.run(VALIDATE, {x.RDI: OUT, x.RSI: USER, x.RDX: OWNER+0xd8})
    require(ptr == OUT, "return pointer")
    tag = mem.read(OUT, 2)
    if tag == 0x1a2:
        payload = mem.bytes_at(OUT+2, 20).hex()
    else:
        ref, length = mem.read(OUT+8, 8), mem.read(OUT+16, 8)
        require(tag == 0x191 and (ref, length) in [(0x7c8a97, 23), (0x7c8aae, 30)], "error payload")
        payload = mem.bytes_at(ref, length).decode()
    units = m.run(STAKE, {x.RDI: 3, x.RSI: OWNER, x.RDX: USER, x.RCX: case[3] % 2})
    require(units == int(tag == 0x1a2), "arm 3")
    require(before == (mem.bytes_at(MAP, 32), mem.bytes_at(ROWS, 0xe000)), "registry mutation")
    return f"{tag} {units} {payload}"


def cases():
    for kind, sizes in enumerate([range(16), range(12), [11, 17, 35, 71], [71, 107]]):
        for n in sizes:
            for head in range(max(1,n) if not kind else 1):
                for k in range(2*n+1):
                    for flag in ([0, 1, 255] if k%2 else [0]):
                        yield kind, n, head, k, (head+k+flag)%19, flag


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=TARGET)
    evidence = anchors(image)
    proof, code = identity(image)
    m = configure(image)
    rows, results = [], []
    counts = Counter()
    for case in cases():
        rows.append(" ".join(map(str,case)))
        result = evaluate(m, case)
        results.append(result)
        counts["layout "+str(case[0])] += 1
        counts[result.split(" ", 2)[2] if result.startswith("401 ") else "success"] += 1
    require({VALIDATE, STAKE, DROP, CLEAN, SEARCH} <= m.seen, "missing helper")
    raw, expected = [("\n".join(lines)+"\n").encode() for lines in (rows, results)]
    output = subprocess.check_output([WORK / "deployer-compare"], input=raw)
    for name, data in [("input", raw), ("target", expected), ("rust", output)]:
        (WORK / ("deployer-"+name)).write_bytes(data)
    require(expected == output, "Rust registry lookup differs")
    controls = {}
    for where, old, new in [(0x420e618, 0x4c, 0x4b), (0x420e636, 0x74, 0x75), (0x420e5ee, 0x18, 0x10)]:
        require(blob(image, where, 1)[0] == old, "mutation offset")
        mutant = configure(image, {where: new})
        case = (0, 3, 1, 3, 18, 0)
        want, got = evaluate(m, case), evaluate(mutant, case)
        require(want != got, "missed status mutation")
        controls[hex(where)] = [want, got]
    stats = dict(target_sha256=TARGET, functions=evidence, inputs=len(rows), categories=counts,
                 input_sha256=digest(raw), native_sha256=digest(expected), rust_sha256=digest(output),
                 steps=m.steps, controls=controls, mismatches=0)
    print("Inputs", len(rows), counts, "mismatches 0. Status mutations", len(controls))
    for name, data in [("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", code.hex()),
                       ("differential.json", json.dumps(stats, indent=2))]:
        path = HERE / name
        if args.save:
            path.write_text(data+"\n")
        require(path.read_text() == data+"\n", name+" changed")


if __name__ == "__main__":
    main()
