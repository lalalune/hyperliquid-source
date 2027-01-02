"""eqcount.py OBJDIR|--saved [N]: the rebuilt withdraw_check against #115 0x44ab4a0..0x44abfaf.

Prints both sizes, both instruction counts and the number of instructions equal in sequence (difflib, Intel
syntax, branch/call targets and RIP-relative operands masked). With N, also prints the diff with N context lines.
--saved reads the body from bodies.bin. Run from the repository root.
"""
import difflib, importlib.util, json, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
START, END = 0x44AB4A0, 0x44ABFAF


def body(arg):
    if arg == "--saved":
        w = json.loads((HERE / "census.json").read_text())["windows"][0]
        return (HERE / "bodies.bin").read_bytes()[w["offset"]:w["offset"] + w.get("source_length", w["end"] - w["start"])]
    spec = importlib.util.spec_from_file_location("pk", HERE / "packet.py")
    pk = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pk)
    found = sorted(set(f[1] for o in pk.Build(arg).objs for f in o.funcs if re.search("withdraw_check", f[0])))
    if not (len(found) == 1):
        raise AssertionError(len(found))
    return found[0]


def norm(text):
    out = []
    for line in text.splitlines():
        m = re.match(r"\s*[0-9a-f]+:\s+(.*)", line)
        if not m or m.group(1).startswith("("):
            continue
        t = re.sub(r"\s+", " ", m.group(1)).strip()
        t = re.sub(r"\s*<[^>]*>", "", t)
        t = re.sub(r"#.*", "", t).strip()
        t = re.sub(r"^(j\w+|call) (0x)?[0-9a-f]+$", r"\1 X", t)
        t = re.sub(r"\[rip\+0x[0-9a-f]+\]", "[RIP]", t)
        out.append(t)
    return out


def dis(args):
    return subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel"] + args, capture_output=True, text=True, check=True).stdout


b = body(sys.argv[1])
with tempfile.NamedTemporaryFile(suffix=".bin") as f:
    f.write(b)
    f.flush()
    rb = norm(subprocess.run(["objdump", "-D", "-b", "binary", "-mi386:x86-64", "-M", "intel", "--no-show-raw-insn", f.name], capture_output=True, text=True, check=True).stdout)
tg = norm(dis(["--start-address=%#x" % START, "--stop-address=%#x" % END, "artifacts/node/115/hl-node"]))
sm = difflib.SequenceMatcher(None, tg, rb, autojunk=False)
eq = sum(x.size for x in sm.get_matching_blocks())
print("target %d B %d instructions; rebuild %d B %d instructions; equal in sequence %d" % (END - START, len(tg), len(b), len(rb), eq))
if len(sys.argv) > 2:
    for line in difflib.unified_diff(tg, rb, "node115", "rebuild", n=int(sys.argv[2]), lineterm=""):
        print(line)
