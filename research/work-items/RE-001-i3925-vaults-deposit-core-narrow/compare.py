"""compare.py OBJDIR|--saved [N]: the rebuilt deposit core against node 115 [0x44ae810, 0x44af2e1).

Prints both sizes and instruction counts, the number of instructions equal in sequence (difflib, Intel syntax,
branch/call targets and RIP-relative operands masked, as RE-001-i3925-p01-deposit-core/eqcount.py does) and the same
count with register names also masked. --saved reads bodies.bin. With N, prints the unified diff with N context lines.
Run from the repository root.
"""
import difflib, hashlib, importlib.util, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
START, END = 0x44AE810, 0x44AF2E1
SYMBOL = "p01wg_eq7deposit"
REG = re.compile(r"\b(r[0-9]+[dwb]?|[re]?[abcd]x|[abcd]l|[re]?[sd]il?|[re]?bp|[re]?sp|xmm[0-9]+)\b")


def body(arg):
    if arg == "--saved":
        return (HERE / "bodies.bin").read_bytes()
    spec = importlib.util.spec_from_file_location("pk", ROOT / "research/work-items/RE-001-i3925-p01-deposit-core/packet.py")
    pk = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pk)
    found = sorted(set(f[1] for o in pk.Build(arg).objs for f in o.funcs if re.search(SYMBOL, f[0])))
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
        t = re.sub(r"\x23.*", "", t).strip()
        t = re.sub(r"^(j\w+|call) (0x)?[0-9a-f]+$", r"\1 X", t)
        t = re.sub(r"\[rip\+0x[0-9a-f]+\]", "[RIP]", t)
        out.append(t)
    return out


def objdump(args):
    return subprocess.run(["objdump", "--no-show-raw-insn", "-M", "intel"] + args, capture_output=True, text=True, check=True).stdout


def main():
    b = body(sys.argv[1])
    with tempfile.NamedTemporaryFile(suffix=".bin") as f:
        f.write(b)
        f.flush()
        rb = norm(objdump(["-D", "-b", "binary", "-mi386:x86-64", f.name]))
    tg = norm(objdump(["-d", "--start-address=%#x" % START, "--stop-address=%#x" % END, str(ROOT / "artifacts/node/115/hl-node")]))
    exact = sum(x.size for x in difflib.SequenceMatcher(None, tg, rb, autojunk=False).get_matching_blocks())
    mt, mr = [REG.sub("R", x) for x in tg], [REG.sub("R", x) for x in rb]
    masked = sum(x.size for x in difflib.SequenceMatcher(None, mt, mr, autojunk=False).get_matching_blocks())
    print("target %d B %d instructions; rebuild %d B %d instructions; equal in sequence %d; with registers masked %d" % (END - START, len(tg), len(b), len(rb), exact, masked))
    print("rebuild sha256 " + hashlib.sha256(b).hexdigest())
    if len(sys.argv) > 2:
        for line in difflib.unified_diff(tg, rb, "node115", "rebuild", n=int(sys.argv[2]), lineterm=""):
            print(line)


if __name__ == "__main__":
    main()
