"""Build RE-011-i3917-bridge-deposit-decision with a stand-in for the vote insert 0x368d380 that may unwind.

The packet stand-in insert_vote only takes the Option, so LLVM treats the call at 0x3f0e6a2 as nounwind and emits no
call-site entry for the bytes before the first landing pad. In #115 that call may unwind (its call-site table starts with
the entry [0, 368, 0, 0]). This recipe copies the packet Cargo project into W (a new directory), adds one possible
panic to insert_vote, builds it as the packet does (rustc 1.95.0, release, -Csave-temps) and copies the .o files into OUT.

  python3 unwinding_callee.py W OUT
"""
import shutil, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "research/work-items/RE-011-i3917-bridge-deposit-decision"
OLD = "    std::hint::black_box((key, proposal, voter, validators, members));\n    next.take()"
NEW = ("    std::hint::black_box((key, proposal, voter, validators, members));\n"
       "    if std::hint::black_box(voter) == usize::MAX {\n        panic!()\n    }\n    next.take()")

work, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
proj = work / "deposit-decision"
(proj / "src").mkdir(parents=True)
for name in ("Cargo.toml", "Cargo.lock"):
    shutil.copy(SRC / name, proj / name)
for path in sorted((SRC / "src").iterdir()):
    shutil.copy(path, proj / "src" / path.name)
main = proj / "src/main.rs"
text = main.read_text()
if text.count(OLD) != 1:
    raise SystemExit("unwinding_callee: stand-in insert_vote not found once")
main.write_text(text.replace(OLD, NEW))
subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--target-dir", str(work / "t"),
                "--", "-Csave-temps"], check=True, cwd=proj)
out.mkdir(parents=True, exist_ok=True)
n = 0
for path in sorted((work / "t").rglob("*.o")):
    shutil.copy(path, out / path.name)
    n += 1
print("unwinding_callee: %d objects" % n)
