#!/usr/bin/env python3
"""RE-010. Check the five bounded #115 selectors against complete Rust symbols."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PARENT = HERE.parent / "RE-010-node115-dispatch-switches"
SPEC = importlib.util.spec_from_file_location("dispatch_switches_115", PARENT / "verify.py")
switches = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(switches)
require = switches.require

# selector index -> (function, callee, Rust root)
HELPERS = {
    2: (0x2cf0440, 0x2784740, "batch"),
    3: (0x2608ee0, 0x27852b0, "cancel"),
    4: (0x250f370, 0x2785a10, "cloid"),
    69: (0x246d020, 0x2c36940, "transfer"),
    81: (0x2392180, 0x2c36940, "transfer"),
}


def rebuild():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        out = Path(tmp) / "limits.o"
        subprocess.run(["rustc", *switches.FLAGS, "--emit=obj", "--crate-type=lib",
                        HERE.relative_to(ROOT) / "roots.rs", "-o", out], cwd=ROOT, check=True)
        return switches.Object(out.read_bytes())


def source(obj, name):
    prefix = f"_ZN5roots{len(name)}{name}17h"
    (symbol, index, value, size), = [s for s in obj.functions if s[0].startswith(prefix)]
    section = ".text." + symbol
    data = obj.data[section]
    require(value == 0 and len(data) == size and obj.sections[index]["name"] == section,
            "Rust FUNC does not span section")
    (offset, kind, callee, addend), = obj.relocations(section)
    method = "resolve_send" if name == "transfer" else "collect_rows"
    require((kind, addend) == (4, -4) and callee.startswith(f".text._ZN5roots12{method}17h"),
            "unexpected call operand")
    require(data[offset-1:offset+4] == bytes.fromhex("e800000000"), "unexpected call encoding")
    return symbol, data, dict(offset=offset, width=4, kind=kind, addend=addend, symbol=callee)


def landing(code, arm, expected):
    # Landing block forwards the payload at +8 with the same context.
    for mnemonic, arg in [("add", "rsi, 8"), ("mov", "rbx, rdi")]:
        ins = code[arm]
        require((ins.mnemonic, ins.op_str) == (mnemonic, arg), "selector ABI")
        arm += ins.size
    require(code[arm].mnemonic == "call" and switches.dest(code[arm]) == expected,
            "selector destination")
    return arm


def verify_body(start, target, body, rel, sink):
    metrics = switches.compare(body, target, [rel])
    require(metrics["relocation_qualified"], "selector body mismatch")
    (call,) = [i for i in switches.decode(target, start).values() if i.mnemonic == "call"]
    require(call.address + 1 == start + rel["offset"] and switches.dest(call) == sink,
            "selector callee mismatch")
    return metrics


def run(write):
    image = switches.read_target(switches.NODE.read_bytes())
    obj = rebuild()
    start, end = image.exact_fde(0x2bdb5b0)
    require(end == 0x2bdb911, "selector FDE")
    selector = switches.decode(image.blob[image.offset(start):image.offset(end)], start)
    table = 0x60a080
    require(switches.dest(selector[0x2bdb5c8]) == table, "selector table")
    offsets = struct.unpack_from("<92i", image.blob, image.offset(table))
    rows, raw, seen = [], bytearray(), {}
    for index, (va, sink, name) in HELPERS.items():
        arm = table + offsets[index]
        call = landing(selector, arm, va)
        _, stop = image.exact_fde(va)
        image.exact_fde(sink)
        target = image.blob[image.offset(va):image.offset(stop)]
        symbol, body, rel = source(obj, name)
        metrics = verify_body(va, target, body, rel, sink)
        # Keep one copy of the transfer monomorphization for both target bodies.
        if symbol not in seen:
            seen[symbol] = len(raw)
            raw.extend(body)
        rel["target_va"] = sink
        rows.append(dict(index=index, name=name, arm=arm, selector_call=call, start=va, end=stop,
                         file_offset=image.offset(va), target_body_sha256=switches.digest(target),
                         source_offset=seen[symbol], source_body_sha256=switches.digest(body),
                         source_symbol=symbol, relocations=[rel], comparison=metrics))
        print(f"{index:2} {name:8} {va:#x}..{stop:#x} -> {sink:#x}  "
              f"raw {metrics['raw_equal_bytes']}/{len(body)}, "
              f"non-relocation {metrics['equal_non_relocation_bytes']}/{len(body)-4}")
    require(len({r["relocations"][0]["symbol"] for r in rows}) == 4, "merged selector callees")
    packet = dict(target_sha256=switches.SHA, selector=start, table=table,
                  rustc=subprocess.check_output(["rustc", "-Vv"], text=True).splitlines(),
                  flags=switches.FLAGS, capstone=switches.capstone.__version__, records=rows)
    for name, value in [("records.json", json.dumps(packet, indent=2, sort_keys=True) + "\n"),
                        ("rebuilt.hex", "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64)) + "\n")]:
        if write:
            (HERE / name).write_text(value)
        else:
            require((HERE / name).read_text() == value, f"changed {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    run(parser.parse_args().write)
