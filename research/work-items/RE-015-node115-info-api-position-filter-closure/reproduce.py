#!/usr/bin/env python3
"""Rebuild the filter_map closure candidate for node #115 0x2c7fd80 and count differing instructions.

Usage: python3 reproduce.py [variant ...]   (default: every variant)
Builds a temporary copy of the packet harness per variant with cargo +1.95.0 --offline --locked,
disassembles the rebuilt <&mut F as FnMut>::call_mut and position_row with objdump, normalizes
relocation-bearing operands (rip+disp, call/jump destinations) and diffs them against the node.
Prints one line per variant: twin diff lines and standalone position_row diff lines.
"""
import os, re, shutil, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
TWIN = (0x2C7FD80, 0x2C80666)
ROW = (0x514D080, 0x514D953)
TARGET_DIR = ROOT / "work/info-api-position-filter-closure/target"
HASH = chr(35)

OLD = """        it.map(|(&asset, p)| (asset, p)).filter_map(|(asset, p)| {
            if p.szi == 0 {
                return None;
            }
            let mut source = match mode {
                Mode::Live(state) => Source::Live(state, cache),
                _ => Source::Dex(dex),
            };
            Some(position_row::<N>(p, asset, *user, &mut source))
        })
"""
LIVE = "let mut source = match mode { Mode::Live(state) => Source::Live(state, cache), _ => Source::Dex(dex) };"
HEAD = "        it.map(|(&asset, p)| (asset, p)).filter_map(|(asset, p)| {\n"
IF_ELSE = HEAD + """            if p.szi != 0 {
                %s
                Some(position_row::<N>(p, asset, *user, &mut source))
            } else { None }
        })
""" % LIVE
BOOL_THEN = HEAD + """            (p.szi != 0).then(|| {
                %s
                position_row::<N>(p, asset, *user, &mut source)
            })
        })
""" % LIVE
SOURCE_FIRST = HEAD + """            %s
            if p.szi == 0 { return None; }
            Some(position_row::<N>(p, asset, *user, &mut source))
        })
""" % LIVE
USER_COPY_FIRST = HEAD + """            if p.szi == 0 { return None; }
            let user = *user;
            %s
            Some(position_row::<N>(p, asset, user, &mut source))
        })
""" % LIVE
VARIANTS = {
    "base": [],
    "ref_key": [(HEAD, "        it.filter_map(|(&asset, p)| {\n")],
    "if_else": [(OLD, IF_ELSE)],
    "bool_then": [(OLD, BOOL_THEN)],
    "source_first": [(OLD, SOURCE_FIRST)],
    "user_copy_first": [(OLD, USER_COPY_FIRST)],
    "user_by_ref": [
        ("        user: Address,\n        source: &mut Source", "        user: &Address,\n        source: &mut Source"),
        ("source.resolve(user, asset", "source.resolve(*user, asset"),
        ("liquidation(p, asset, user, dex", "liquidation(p, asset, *user, dex"),
        ("position_row::<N>(p, asset, *user, &mut source)", "position_row::<N>(p, asset, user, &mut source)"),
        ("MAIN        black_box(Default::default()),", "        &black_box(Default::default()),"),
    ],
}


def dis(path, start=None, stop=None, symbol=None):
    args = ["objdump", "-d", "--no-show-raw-insn", "-M", "intel"]
    args += ["--disassemble=" + symbol] if symbol else ["--start-address=%d" % start, "--stop-address=%d" % stop]
    out = subprocess.run(args + [str(path)], capture_output=True, text=True, check=True).stdout
    lines = []
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+(.*)", line)
        if not m:
            continue
        ins = re.sub(r"\s+<.*", "", m.group(2))
        ins = re.sub(r"rip\+0x[0-9a-f]+", "rip+X", ins)
        ins = re.sub(r"\s*" + HASH + " .*", "", ins)
        ins = re.sub(r"^(call|j[a-z]+)\s+[0-9a-f]+$", r"\1 T", ins)
        lines.append(ins.strip())
    return lines


def diff_count(a, b):
    with tempfile.TemporaryDirectory() as d:
        pa, pb = Path(d, "a"), Path(d, "b")
        pa.write_text("\n".join(a) + "\n")
        pb.write_text("\n".join(b) + "\n")
        out = subprocess.run(["diff", str(pa), str(pb)], capture_output=True, text=True).stdout
    return sum(1 for line in out.splitlines() if line[:1] in "<>")


def symbols(binary, needle):
    out = subprocess.run(["nm", str(binary)], capture_output=True, text=True, check=True).stdout
    return [l.split()[2] for l in out.splitlines() if needle in l and l.split()[1] in "tT"]


def run(name):
    with tempfile.TemporaryDirectory() as d:
        h = Path(d, "harness")
        shutil.copytree(HERE / "harness", h)
        lib, main = h / "mylib/src/lib.rs", h / "mybin/src/main.rs"
        for old, new in VARIANTS[name]:
            f = lib
            if old.startswith("MAIN"):
                f, old = main, old[4:]
            text = f.read_text()
            assert text.count(old) == (2 if f is main else 1), (name, old[:60])
            f.write_text(text.replace(old, new))
        for rs in sorted(h.rglob("*.rs")):
            rs.touch()
        (TARGET_DIR / "release/mybin").unlink(missing_ok=True)
        env = dict(os.environ, CARGO_TARGET_DIR=str(TARGET_DIR))
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"],
                       cwd=h, env=env, check=True)
    binary = TARGET_DIR / "release/mybin"
    twins = symbols(binary, "8call_mut17h")
    rows = symbols(binary, "12position_row17h")
    node_twin = dis(NODE, *TWIN)
    if len(twins) != 1 or len(rows) != 1:
        print("%-16s no separate call_mut/position_row (call_mut %d, position_row %d)" % (name, len(twins), len(rows)))
        return
    built = dis(binary, symbol=twins[0])
    t = diff_count(node_twin, built)
    r = diff_count(dis(NODE, *ROW), dis(binary, symbol=rows[0]))
    print("%-16s twin_0x2c7fd80_diff_lines=%d (node %d insns, rebuilt %d)  standalone_0x514d080_diff_lines=%d"
          % (name, t, len(node_twin), len(built), r), flush=True)


if __name__ == "__main__":
    for v in sys.argv[1:] or list(VARIANTS):
        run(v)
