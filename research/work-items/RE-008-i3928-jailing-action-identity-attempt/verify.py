#!/usr/bin/env python3
"""Attempt on 0x3c3c260 (CStaking jailing action) of node #115: compile probe.rs, compare it with the target, check records.json.

  verify.py           compile, compare, and require the recorded numbers (rustc 1.95.0, llvm-objdump)
  verify.py --static  target side only: digest, size and the recorded call list, no compiler
  verify.py --write   rewrite records.json
The node is disassembled, never run. This is a near miss: no byte identity is claimed.
"""
import difflib, hashlib, json, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3C3C260, 0x3C3CFB1
FLAGS = ["--crate-type=rlib", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=4", "-Crelocation-model=pie",
         "--edition=2024", "-Awarnings"]
EXTRA = ["-Cllvm-args=-inline-threshold=200"]
NAME = "jailing_action"
REG = re.compile(r"%(?!rsp\b|xmm)(?:r|e)?(?:[a-d]x|[a-d]l|[sd]il?|bpl?|\d+)[dbwl]?\b")
SLOT = re.compile(r"(?:0x[0-9a-f]+)?\(%rsp\)")


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def need(ok, what):
    if not ok:
        raise SystemExit("REJECT " + what)


def run(*command, **kw):
    return subprocess.run(command, check=True, capture_output=True, text=True, **kw).stdout


def parse(text, base):
    """[(offset, text, relocation symbol or destination)]; branch targets, call targets and rip displacements removed."""
    rows = []
    for line in text.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+(\S.*)$", line)
        if not m:
            continue
        if m[2].startswith("R_X86"):
            rows[-1][2] = re.sub(r"[-+]0x[0-9a-f]+$", "", m[2].split()[-1])
            continue
        body, _, note = m[2].partition("#")
        body = re.sub(r"\s+", " ", re.sub(r"<.*?>", "", body)).strip()
        where = None
        call = re.match(r"^(j\w+|callq) (0x[0-9a-f]+)$", body)
        if call:
            where = int(call[2], 16) if call[1] == "callq" else None
            body = call[1]
        elif "(%rip)" in body:
            slot = re.match(r"\s*(0x[0-9a-f]+)", note)
            where = int(slot[1], 16) if slot else None
            body = re.sub(r"-?(?:0x[0-9a-f]+)?\(%rip\)", "X(%rip)", body)
        rows.append([int(m[1], 16) - base, body, where])
    return rows


def target():
    need(hashlib.sha256(NODE.read_bytes()).hexdigest() == SHA, "node digest")
    return parse(run("llvm-objdump", "-d", "--no-show-raw-insn", f"--start-address={START:#x}", f"--stop-address={END:#x}", NODE), START)


def compiled():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        run("rustc", "+1.95.0", *FLAGS, "--crate-name=base", HERE / "base/lib.rs", "-o", tmp / "libbase.rlib")
        run("rustc", "+1.95.0", *FLAGS, *EXTRA, "--crate-name=p", "--extern", f"base={tmp}/libbase.rlib", HERE / "probe.rs",
            "-o", tmp / "libp.rlib")
        run("ar", "x", "libp.rlib", cwd=tmp)
        for o in sorted(tmp.glob("*.o")):
            m = re.search(r"^\S+ (\S+) T " + NAME + "$", run("nm", "-S", o), re.M)
            if m:
                return int(m[1], 16), parse(run("llvm-objdump", "-dr", "--no-show-raw-insn", "--disassemble-symbols=" + NAME, o), 0)
    raise SystemExit("REJECT symbol missing")


def blank(s):
    return SLOT.sub("S", REG.sub("R", s))


def equal(a, b):
    return sum(m.size for m in difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks())


def calls(rows):
    return [(r[1].startswith("callq *"), r[2]) for r in rows if r[1].startswith("callq")]


def short(symbol):
    text = run("rustfilt", symbol.replace(".text.", "")).strip() if __import__("shutil").which("rustfilt") else symbol
    return re.sub(r"::h[0-9a-f]{16}$", "", text)


def main():
    records = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_213_2104) if (HERE / "records.json").exists() else {}
    t = target()
    want = [[r[0], f"{r[2]:#x}" if r[2] else r[1]] for r in t if r[1].startswith("callq")]
    if "--static" in sys.argv:
        need(len(t) == records["target_instructions"], "instruction count")
        need(want == records["target_calls"], "call list")
        print("static ok:", len(t), "instructions,", len(want), "calls")
        return
    size, c = compiled()
    exact = equal([r[1] for r in t], [r[1] for r in c])
    shape = equal([blank(r[1]) for r in t], [blank(r[1]) for r in c])
    a, b = calls(t), calls(c)
    pairs = {}
    # the call order of both bodies: same length, same kind (direct or through a slot), one symbol per destination
    same = len(a) == len(b) and all(x[0] == y[0] for x, y in zip(a, b))
    for x, y in zip(a, b):
        if x[1] and y[1]:
            same &= pairs.setdefault(y[1], x[1]) == x[1]
    same &= len(set(pairs.values())) == len(pairs)
    now = dict(target_sha256=SHA, start=f"{START:#x}", end=f"{END:#x}", target_bytes=END - START, target_instructions=len(t),
               target_calls=want, compiled_bytes=size, compiled_instructions=len(c), equal_instructions_exact=exact,
               equal_instructions_registers_and_slots_blanked=shape, call_sequence_equal=same,
               flags=FLAGS + EXTRA)
    if "--write" in sys.argv:
        (HERE / "records.json").write_text(json.dumps(now, indent=1) + "\n")
    else:
        need(now == records, "records.json: " + ", ".join(k for k in now if now[k] != records.get(k)))
    print(f"target {END - START} B {len(t)} instructions; compiled {size} B {len(c)}; equal {exact}; "
          f"registers and stack slots blanked {shape}; call sequence equal {same} ({len(b)} calls, {len(pairs)} bound symbols)")
    if "-v" in sys.argv:
        for s, v in sorted(pairs.items(), key=lambda p: p[1]):
            print(f"  {v:#x}  {s[:150]}")
        A, B = [blank(r[1]) for r in t], [blank(r[1]) for r in c]
        for tag, i, j, k, l in difflib.SequenceMatcher(None, A, B, autojunk=False).get_opcodes():
            if tag != "equal":
                print(f"  {START + t[min(i, len(t) - 1)][0]:#x}", [r[1] for r in t[i:j]], "->", [r[1] for r in c[k:l]])


if __name__ == "__main__":
    main()
