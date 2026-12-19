"""RE-011 #3922. Mutation check of this packet's verify.py. MIT.

Each mutant disables one check of verify.py's relaxation_mask() or window(): the `check(` call
whose message contains the fragment below becomes a bare tuple, so it is evaluated and ignored.
One more mutant flips the sign of the relocation addend. Each mutant is copied with windows.json
to work/lwr-mutants/<n>/ and run with --self-test; it must exit non-zero, meaning the data run or
one of the self-test corruptions noticed the missing check.

The "fully masked" check is not mutated: check 4 already implies it, because a field must be an
instruction rel32/disp32, so the opcode bytes of a window are never all masked.
"""
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
# Message fragment of each check; each occurs once between relaxation_mask() and registry_drift().
CHECKS = ("target digest", "source digest/extent", "is not one FDE", "linear decode does not end",
          "field kind", "overlapping field", "is not an instruction rel32/disp32", "TLS field operand",
          "not PC-relative", "IE->LE relaxation bytes", "GOT field outside .got", "GOT slot without",
          "destination outside the image", "call not at an FDE start", "resolves to two destinations",
          "differs outside masked fields")
ADDEND = ("dest = start + off + value - add", "dest = start + off + value + add")


def mutants(text):
    lo, hi = text.index("\ndef relaxation_mask("), text.index("\ndef registry_drift(")
    for phrase in CHECKS:
        region = text[lo:hi]
        if region.count(phrase) != 1:
            sys.exit(f"FAIL: check message {phrase!r} occurs {region.count(phrase)} times")
        call = text.rindex("check(", lo, lo + region.index(phrase))
        yield "check: " + phrase, text[:call] + text[call + len("check"):]
    if text.count(ADDEND[0]) != 1:
        sys.exit("FAIL: addend expression not found")
    yield "addend sign flipped", text.replace(*ADDEND)


def main():
    base = ROOT / "work" / "lwr-mutants"
    shutil.rmtree(base, ignore_errors=True)
    survived = []
    try:
        for k, (name, text) in enumerate(mutants((HERE / "verify.py").read_text())):
            d = base / f"m{k:02d}"
            d.mkdir(parents=True)
            (d / "verify.py").write_text(text)
            shutil.copyfile(HERE / "windows.json", d / "windows.json")
            p = subprocess.run([sys.executable, "-B", str(d / "verify.py"), "--self-test"],
                               capture_output=True, text=True, cwd=ROOT)
            why = (p.stderr.strip().splitlines() or ["exit 0"])[-1]
            print(f"{'killed' if p.returncode else 'SURVIVED'}: {name}: {why}")
            if not p.returncode:
                survived.append(name)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    if survived:
        sys.exit(f"FAIL: {len(survived)} of {k + 1} mutants survived: {', '.join(survived)}")
    print(f"PASS: {k + 1}/{k + 1} mutants killed")


if __name__ == "__main__":
    main()
