"""RE-010 #3924. Partial rebuild probe of the 92-arm action check FDE 0x2bdb920..0x2bdba96.

Default: check committed probe.json and rebuilt.hex against node #115 (no rustc).
--rebuild: compile main.rs with rustc 1.95.0 twice and rewrite both files.
"""
import argparse
import collections
import difflib
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "wrapped", HERE.parent / "RE-010-node115-wrapped-action-caller/verify.py")
wrapped = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wrapped)
d = wrapped.d
require = d.require
START, END, TABLE, ARMS = 0x2bdb920, 0x2bdba96, 0x60a1f0, 92
FLAGS = ["-Copt-level=3", "-Coverflow-checks=yes", "--edition", "2021", "-Ccodegen-units=1"]
SYMBOL = re.compile(r"4main5check17h")


def target():
    node = d.read_target(d.NODE.read_bytes())
    require(node.exact_fde(START) == (START, END), "FDE")
    off = node.offset(START)
    body = node.blob[off:off + END - START]
    toff = node.offset(TABLE)
    rel = struct.unpack_from("<%di" % ARMS, node.blob, toff)
    arms = [TABLE + r - START for r in rel]
    require(all(0 <= a < END - START for a in arms), "table destinations inside the FDE")
    return body, arms


def listing(body):
    md = d.capstone.Cs(d.capstone.CS_ARCH_X86, d.capstone.CS_MODE_64)
    out = []
    for ins in md.disasm(body, 0):
        op = ins.op_str
        if ins.mnemonic == "call" and op.startswith("0x"):
            op = "EXT"
        elif ins.mnemonic.startswith("j") and op.startswith("0x"):
            op = "L"
        op = re.sub(r"rip [+-] 0x[0-9a-f]+", "rip+X", op).replace("[rip]", "[rip+X]")
        out.append(f"{ins.mnemonic} {op}")
    require(sum(len(i.bytes) for i in md.disasm(body, 0)) == len(body), "decode")
    return out


def metrics(body, tbody):
    a, b = listing(tbody), listing(body)
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    unmatched = sum(max(i2 - i1, j2 - j1) for tag, i1, i2, j1, j2 in sm.get_opcodes() if tag != "equal")
    ca, cb = collections.Counter(a), collections.Counter(b)
    return dict(bytes=len(body), target_bytes=len(tbody), instructions=len(b), target_instructions=len(a),
                sequence_unmatched=unmatched, only_target=dict(sorted((ca - cb).items())),
                only_rebuilt=dict(sorted((cb - ca).items())), source_body_sha256=d.digest(body),
                byte_identical=body == tbody)


def build():
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / "main.o"
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-type=bin", "--emit=obj", "-Awarnings",
                        "-o", str(obj), str(HERE / "main.rs")], check=True)
        o = d.Object(obj.read_bytes())
        hits = [f for f in o.functions if SYMBOL.search(f[0])]
        require(len(hits) == 1, "one check symbol")
        name = hits[0][0]
        return o.data[".text." + name], [dict(offset=p, kind=k, symbol=re.sub(r"17h[0-9a-f]{16}E", "", s))
                                         for p, k, s, a in o.relocations(".text." + name)]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args(argv)
    tbody, arms = target()
    groups = collections.defaultdict(list)
    for i, a in enumerate(arms):
        groups[a].append(i)
    out, code = HERE / "probe.json", HERE / "rebuilt.hex"
    if args.rebuild:
        compiler = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
        require(compiler.startswith("rustc 1.95.0 "), "compiler")
        body, relocs = build()
        again, _ = build()
        require(body == again, "repeat build")
        print("rustc +1.95.0", *FLAGS, "main.rs; two builds agree")
    else:
        body = bytes.fromhex(code.read_text(encoding="utf-8"))
        relocs = json.loads(out.read_text(encoding="utf-8"))["relocations"]
    stats = metrics(body, tbody)
    packet = dict(target_sha256=d.SHA, start=hex(START), end=hex(END), target_body_sha256=d.digest(tbody),
                  table=hex(TABLE), table_entries=ARMS,
                  arm_blocks={hex(START + a): v for a, v in sorted(groups.items())},
                  flags=FLAGS, compiler="rustc 1.95.0", capstone=d.capstone.__version__,
                  main_rs_sha256=d.digest((HERE / "main.rs").read_bytes()),
                  probe=stats, relocations=relocs)
    data = json.dumps(packet, indent=2) + "\n"
    hexed = "\n".join(body[i:i + 64].hex() for i in range(0, len(body), 64)) + "\n"
    if args.rebuild:
        out.write_text(data, encoding="utf-8")
        code.write_text(hexed, encoding="utf-8")
    require(out.read_text(encoding="utf-8") == data and code.read_text(encoding="utf-8") == hexed, "committed probe results")
    print("node115", d.SHA, f"{hex(START)}..{hex(END)}", "table", hex(TABLE), len(groups), "distinct arm blocks")
    print("probe", json.dumps(stats, sort_keys=True))
    print("partial: same instruction multiset except branch sense, block layout differs" if not stats["byte_identical"]
          else "byte identical")


if __name__ == "__main__":
    main()
