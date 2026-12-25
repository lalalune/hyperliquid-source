#!/usr/bin/env python3
"""Attempts on two staking bodies of node #115: compile reward.rs, lifecycle.rs and lifecycle_bodies.rs, compare them with the target, check records.json.

  verify.py           compile, compare, and require the recorded numbers (rustc 1.95.0, cargo offline, llvm-objdump)
  verify.py --static  target side only: digest, size and the recorded call lists, no compiler
  verify.py --write   rewrite records.json
  verify.py -v        also print the call destinations and every difference
The node is disassembled, never run. These are near misses: no byte identity is claimed.
"""
import difflib, hashlib, json, os, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOCK = ROOT / "research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml"  # parking_lot for env.rs
FLAGS = ["-Copt-level=3", "-Coverflow-checks=yes", "--edition=2024", "-Awarnings"]
IMPORT = "-Cllvm-args=-import-instr-limit=82"
CASES = {  # options: extra compiler options of the two steps that hold the body
    "reward": dict(start=0x422ABF0, end=0x422C320, symbol="BucketDecision3run", options=[]),
    "lifecycle": dict(start=0x3C3D480, end=0x3C3F412, symbol="lifecycle", options=["-Cllvm-args=-inline-threshold=200"]),
    "lifecycle_bodies": dict(start=0x3C3D480, end=0x3C3F412, symbol="lifecycle", options=["-Cllvm-args=-inline-threshold=200"]),
}
REG = re.compile(r"%(?!rsp\b|xmm)(?:r|e)?(?:[a-d]x|[a-d]l|[sd]il?|bpl?|\d+)[dbwl]?\b")
SLOT = re.compile(r"(?:0x[0-9a-f]+)?\(%rsp\)")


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


def target(case):
    return parse(run("llvm-objdump", "-d", "--no-show-raw-insn", f"--start-address={case['start']:#x}",
                     f"--stop-address={case['end']:#x}", NODE), case["start"])


def dependencies():
    out = Path(os.environ.get("PACKET_TARGET_DIR", ROOT / "work/i3928-identity-deps"))
    run("cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-j4", "--manifest-path", LOCK, "--target-dir", out)
    deps = out / "release/deps"
    return deps, next(iter(sorted(deps.glob("libparking_lot-*.rlib"))))


def compiled(name, case, deps, lot):
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        lib = ["--crate-type=rlib", "-Clinker-plugin-lto", "-L", f"dependency={deps}", "--out-dir", tmp]
        (tmp / "driver.rs").write_text("fn main() { l1::retain(); }\n")
        rustc = ["rustc", "+1.95.0", *FLAGS]
        run(*rustc, *lib, "-Ccodegen-units=4", "--crate-name=base", HERE / "base/lib.rs")
        run(*rustc, *lib, "--crate-name=env", "--extern", f"parking_lot={lot}", HERE / "env.rs")
        run(*rustc, *lib, "-Ccodegen-units=16", *case["options"], "--crate-name=l1", "--extern", f"base={tmp}/libbase.rlib",
            "--extern", f"env={tmp}/libenv.rlib", HERE / f"{name}.rs")
        # The callees are only declared, so the link step fails after ThinLTO has written the objects.
        r = subprocess.run([*rustc, "-Ccodegen-units=16", "-Clto=thin", "-Csave-temps", *case["options"],
                            IMPORT, "--crate-name=driver",
                            "-L", f"dependency={deps}", "-L", f"dependency={tmp}", "--extern", f"l1={tmp}/libl1.rlib",
                            tmp / "driver.rs", "--out-dir", tmp], capture_output=True, text=True)
        need(r.returncode == 0 or "linking with" in r.stderr, "driver: " + r.stderr[:2000])
        for o in sorted(tmp.glob("*.o")):
            for m in re.finditer(r"^\S+ (\S+) [tT] (\S*" + case["symbol"] + r"\S*)$", run("nm", "-S", o), re.M):
                if int(m[1], 16) > 4000:
                    return int(m[1], 16), parse(run("llvm-objdump", "-dr", "--no-show-raw-insn", "--disassemble-symbols=" + m[2], o), 0)
    raise SystemExit("REJECT symbol missing")


def blank(s):
    return SLOT.sub("S", REG.sub("R", s))


def equal(a, b):
    return sum(m.size for m in difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks())


def frame(rows):
    return next(int(r[1].split("$")[1].split(",")[0], 16) for r in rows if re.match(r"^subq \$0x[0-9a-f]+, %rsp$", r[1]))


def calls(rows):
    return [[r[0], f"{r[2]:#x}" if r[2] else r[1]] for r in rows if r[1].startswith("callq")]


def main():
    path = HERE / "records.json"
    records = json.loads(path.read_text()) if path.exists() else {}
    need(hashlib.sha256(NODE.read_bytes()).hexdigest() == SHA, "node digest")
    now = dict(target_sha256=SHA, flags=FLAGS + [IMPORT], bodies={})
    static = "--static" in sys.argv
    deps, lot = (None, None) if static else dependencies()
    for name, case in CASES.items():
        t = target(case)
        row = dict(start=f"{case['start']:#x}", end=f"{case['end']:#x}", target_bytes=case["end"] - case["start"],
                   target_instructions=len(t), target_frame=frame(t), target_calls=calls(t))
        if static:
            for k, v in row.items():
                need(v == records["bodies"][name][k], f"{name}: {k}")
            print(f"static ok: {name} {len(t)} instructions, {len(row['target_calls'])} calls")
            continue
        size, c = compiled(name, case, deps, lot)
        A, B = [blank(r[1]) for r in t], [blank(r[1]) for r in c]
        row.update(options=case["options"], compiled_bytes=size, compiled_instructions=len(c), compiled_frame=frame(c),
                   compiled_call_count=sum(r[1].startswith("callq") for r in c),
                   equal_instructions_exact=equal([r[1] for r in t], [r[1] for r in c]),
                   equal_instructions_registers_and_slots_blanked=equal(A, B))
        now["bodies"][name] = row
        print(f"{name}: target {row['target_bytes']} B {len(t)} instructions; compiled {size} B {len(c)}; equal "
              f"{row['equal_instructions_exact']}; registers and stack slots blanked "
              f"{row['equal_instructions_registers_and_slots_blanked']}; frame {row['target_frame']:#x}/{row['compiled_frame']:#x}; "
              f"calls {len(row['target_calls'])}/{row['compiled_call_count']}")
        if "-v" in sys.argv:
            for tag, i, j, k, l in difflib.SequenceMatcher(None, A, B, autojunk=False).get_opcodes():
                if tag != "equal":
                    print(f"  {case['start'] + t[min(i, len(t) - 1)][0]:#x}", [r[1] for r in t[i:j]], "->", [r[1] for r in c[k:l]])
    if static:
        return
    if "--write" in sys.argv:
        path.write_text(json.dumps(now, indent=1) + "\n")
    else:
        need(now == records, "records.json differs")


if __name__ == "__main__":
    main()
