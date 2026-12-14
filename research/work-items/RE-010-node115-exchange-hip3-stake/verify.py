"""Offline byte comparison, caller binding, error copy and live gate for #115."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115"
OUTDIR = WORK / "hip3-guard"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
import x86_115 as x
from byte_progress import compare, digest, require
from census import object_functions
from compare import object_operands

source = HERE.parent / "RE-010-node115-exchange-stake-gate/verify.py"
spec = importlib.util.spec_from_file_location("gate", source)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GUARD, CALLER, CHECK = 0x2c4fa30, 0x2c47660, 0x2c59480
require((gate.TARGET, gate.accounts.GATE) == (TARGET, CHECK), "gate identity")
OWN, USER, OUT = gate.OWN, gate.USER, gate.OUT
ARGS = {x.RDI: OUT, x.RSI: OWN, x.RDX: USER}


def blob(image, at, n):
    offset = image.offset(at)
    return image.blob[offset:offset+n]


def caller(image):
    edges = {}
    _, end = image.exact_fde(CALLER)
    require(end >= 0x2c4aa5b, "caller boundary")
    for at, to in [(0x2c48f6e, 0x2c4faf0), (0x2c48fa9, 0x2bf2c70),
                   (0x2c4aa37, GUARD), (0x2c4aa56, 0x2bee530)]:
        op, delta = struct.unpack("<Bi", blob(image, at, 5))
        require(op == 0xe8 and at+5+delta == to, "caller edge")
        edges[hex(at)] = hex(to)
    table = 0x60a848
    require(table+struct.unpack("<i", blob(image, table+3*4, 4))[0] == 0x2c48f3c, "arm three")
    for at in [0x2c480e2, 0x2c4879a]:
        require(at+7+struct.unpack("<i", blob(image, at+3, 4))[0] == table, "arm table")
    require(blob(image, 0x2c48f54, 5).hex() == "410fb65a01", "flag")
    require(blob(image, 0x2c48f93, 8).hex() == "84db0f84891a0000", "flag zero")
    require(blob(image, 0x2c4aa2c, 11).hex() == "488d9424bc0200004c89f6", "owner and address")
    require(blob(image, 0x2c4aa3c, 12).hex() == "6681bc24f0000000a2017537", "caller tag")
    return dict(start=hex(CALLER), end=hex(end), sha256=digest(blob(image, CALLER, end-CALLER)),
                direct=edges, selector=3, table=hex(table))


def build():
    lib = WORK / "build/release"
    cmd = ["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
           "--message-format=json", "--manifest-path", "src/exchange/Cargo.toml",
           "--target-dir", lib.parent]
    result = subprocess.check_output(cmd, cwd=ROOT, text=True)
    staking, = [f for r in map(json.loads, result.splitlines())
                if r["reason"] == "compiler-artifact" and r["target"]["name"] == "node115_staking"
                for f in r["filenames"] if f.endswith(".rlib")]
    for name in ("split", "repeat", "whole"):
        folder = OUTDIR / name
        folder.mkdir(parents=True, exist_ok=True)
        flags = ["--cfg", "whole"] if name == "whole" else []
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--emit=obj,link", "--crate-name", "guard",
                        "-Crelocation-model=pie", "-Ccodegen-units=1", "-Copt-level=3", "-Coverflow-checks=yes",
                        "--extern", f"exchange={lib}/libexchange.rlib", "--extern", f"node115_staking={staking}",
                        "-L", f"dependency={lib}/deps", "--out-dir", folder, *flags, HERE / "guard.rs"],
                       check=True, cwd=ROOT)
        obj = (folder / "guard.o").read_bytes()
        (code, ops), = [(data, object_operands(obj, sym)) for names, data, _ in object_functions(obj)
                        for sym in names if "5guard5guard17h" in sym]
        (offset, kind, addend, symbol, local), = ops
        check, = [data for names, data, _ in object_functions(obj)
                  if any("5guard5check17h" in s for s in names)]
        require((offset, kind, addend) == (91, 4, -4) and not symbol and check == local, "check relocation")
        yield code


def bind(code, target):
    require(len(code) == len(target) == 192, "extent")
    require(target[90] == 0xe8, "opcode")
    require(GUARD+95+struct.unpack_from("<i", target, 91)[0] == CHECK, "destination")
    masks = [dict(offset=91, width=4, kind=4, addend=-4)]
    result = compare(code, target, masks)
    require(result["relocation_qualified"], "instruction")
    return masks, result


def identity(image):
    _, end = image.exact_fde(GUARD)
    target = blob(image, GUARD, end-GUARD)
    code, other, whole = build()
    require(code == other, "repeat object")
    masks, stats = bind(code, target)
    counts = Counter()
    for i in range(len(target)):
        changed = bytearray(target)
        changed[i] ^= 1
        try:
            bind(code, changed)
        except ValueError as exc:
            counts[str(exc)] += 1
        else:
            raise ValueError(f"undetected change at {i}")
    require(counts == dict(instruction=187, opcode=1, destination=4), "control reasons")
    negative = compare(whole, target, masks)
    require(not negative["relocation_qualified"], "whole address copy now matches")
    row = dict(start=GUARD, end=end, source_offset=0, source_body_sha256=digest(code),
               target_body_sha256=digest(target), target_hex=target.hex(), relocations=masks,
               comparison=stats, direct="0x2c59480", controls=dict(counts),
               whole_address=dict(source_hex=whole.hex(), comparison=negative))
    print(stats, dict(counts), "whole copy mismatches", negative["non_relocation_difference_offsets"], flush=True)
    return row, code


def live_cases():
    for chain, (role, deployer) in enumerate([(200000, 100000), (5*10**13, 10**10),
                                             (10**10, 10**10), (5*10**13, 5*10**13)]):
        for member in range(3):
            for outcome in range(4):
                threshold = role*(member == 1)+deployer*(outcome == 2)
                for amount in sorted({0, max(0, threshold-1), threshold, threshold+1, (1 << 64)-1}):
                    for address in (bytes(20), gate.key(1)):
                        yield address, chain, amount, member, outcome


def live(m, case, layout):
    address, chain, amount, member, outcome = case
    account = (4, chain, 1, 1, 0, [(0, 0, 0), (0, 0, 0)], 1, amount, 0, [])
    gate.prepare(m, (account, (0xfd0016, 60, 0), [], member, outcome, 0, 0, []), layout)
    m.memory.put_bytes(USER, address)
    m.run(GUARD, ARGS)
    require((m.required == "-") == (not any(address)), "gate invocation")
    require(set(m.allocations) == m.freed, "allocation balance")
    require(m.memory.bytes_at(USER, 20) == address, "address modified")
    return str(m.memory.read(OUT, 2))


def differential(image):
    m = gate.configure(image)
    m.real = gate.REAL | {CHECK}
    cases = list(live_cases())
    inputs = "".join(" ".join(map(str, [*address, *other]))+"\n" for address, *other in cases)
    output = []
    for name in ["split", "whole"]:
        rows = subprocess.check_output([OUTDIR / name / "guard"], input=inputs, text=True).splitlines()
        require(len(rows) == len(cases), "case count")
        output.append(rows)
    require(output[0] == output[1], "whole copy behavior")
    observed = []
    for i, case in enumerate(cases):
        for layout in (0, 2):
            value = live(m, case, layout)
            require(value == output[0][i], f"case {i}, layout {layout}, #115 {value}, Rust {output[0][i]}")
            observed.append(value)
    code = x.decode_range(image, GUARD, GUARD+192)
    require(all(r.va in m.seen for r in code), "guard paths")
    stats = dict(cases=len(cases), comparisons=len(observed), mismatches=0, instructions=len(code),
                 skipped=sum(not any(c[0]) for c in cases)*2, counts=dict(Counter(observed)))
    for name, data in [("inputs", inputs), ("rust", "\n".join(output[0])), ("target", "\n".join(observed))]:
        (OUTDIR / (name+".txt")).write_text(data)
        stats[name+"_sha256"] = digest(data.encode())
    print(stats, flush=True)
    return stats


def contract(image, patches=None):
    # Distinguish a full propagated error from success, where only the tag is live.
    m = x.Machine(image, patches)
    mem = m.memory
    sentinel = b"\xa5"*112
    stream = bytearray()
    calls = []

    def check(cpu):
        user = mem.bytes_at(cpu.regs[x.RDX], 20)
        calls.append((user, cpu.regs[x.RSI], cpu.regs[x.RCX]))
        mem.put_bytes(cpu.regs[x.RDI], answer)

    m.calls = {CHECK: check}
    for i in range(161):
        address = ((1 << i) >> 1).to_bytes(20, "little")
        for tag in (0x1a2, 0x11a, 0xc5):
            answer = struct.pack("<H", tag)+bytes((i+v) % 256 for v in range(110))
            calls.clear()
            mem.reset(0x5200)
            mem.put_bytes(USER, address)
            mem.put_bytes(OUT, sentinel)
            m.run(GUARD, ARGS)
            got = mem.bytes_at(OUT, 112)
            expected = b"\xa2\x01"+sentinel[2:] if i == 0 or tag == 0x1a2 else answer
            if calls != ([(address, OWN, 4)] if i else []):
                return dict(case=i, tag=tag, difference="arguments")
            if got != expected:
                return dict(case=i, tag=tag, difference="output")
            stream.extend(got)
    require(not patches, "undetected mutation")
    (OUTDIR / "propagation.bin").write_bytes(stream)
    return dict(cases=len(stream)//112, sha256=digest(stream), mismatches=0)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=TARGET)
    incoming = caller(image)
    bound, code = identity(image)
    propagation = contract(image)
    changes = {}
    for at, old, new in [(0x2c4fa6b, 0x74, 0x75), (0x2c4fa78, 0x10, 0x0f),
                         (0x2c4fa86, 4, 0), (0x2c4fa96, 0x75, 0x74),
                         (0x2c4fa9b, 0xa2, 0xa3), (0x2c4fab1, 0x60, 0x50)]:
        require(blob(image, at, 1)[0] == old, f"mutation byte {at:#x}")
        changes[hex(at)] = dict(original=old, replacement=new, **contract(image, {at: new}))
    print(propagation, len(changes), "semantic mutations detected", flush=True)
    result = dict(node115_sha256=TARGET, caller=incoming, records=[bound], propagation=propagation,
                  changes=changes, live=differential(image))
    for name, data in [("bindings.json", json.dumps(result, sort_keys=True, indent=2)), ("rebuilt.hex", code.hex())]:
        if args.save:
            (HERE / name).write_text(data+"\n")
        require((HERE / name).read_text() == data+"\n", "guard proof "+name)
    print("node #115", TARGET, "guard bound to caller and stake requirement gate")


if __name__ == "__main__":
    main()
