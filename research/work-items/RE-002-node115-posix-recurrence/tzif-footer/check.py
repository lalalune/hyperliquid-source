from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "transition-text"))
from check import check, compare

import subprocess as sp

check([0x161e320, 0x16234e0], {
    0x161ebcc: "je 0x161ef29", 0x161ebe2: "call qword ptr [rip + 0x4ec10c0]",
    0x161ec00: "je 0x161ed2e", 0x161ed2e: "test rsi, rsi",
    0x161ed31: "je 0x161eead", 0x161ed37: "cmp byte ptr [rdi], 0xa",
    0x161ed3a: "jne 0x161eead", 0x161ed40: "cmp byte ptr [rdi + rsi - 1], 0xa",
    0x161ed45: "jne 0x161eead", 0x161ed4b: "call 0x16285b0",
    0x161ed53: "je 0x161ee9e", 0x161ed59: "cmp byte ptr [rax], 0x3a",
    0x161ed5c: "je 0x161eead", 0x161ed6e: "call 0x161dd30",
    0x161ed82: "jne 0x161eead", 0x161ed8d: "cmp byte ptr [rsp + 0x60], 2",
    0x161ed92: "sete cl", 0x161ed9d: "call 0x16234e0",
})
node = "artifacts/node/115/hl-node"
slot, = [s for s in sp.check_output(["readelf","-rW",node],text=True).splitlines()
         if s.startswith("00000000064dfca8 ")]
print(slot)
assert slot.split()[-2:] == ["R_X86_64_RELATIVE","16815e0"]
frames = sp.check_output(["readelf","-wf",node],text=True)
for start in (0x161dd30, 0x16285b0, 0x16815e0):
    frame, = [s for s in frames.splitlines() if f"pc={start:016x}.." in s]
    print(frame)
    end = int(frame.split("..")[1],16)
    print(sp.check_output(["objdump","-d","-Mintel",f"--start-address={start}",
                           f"--stop-address={end}",node],text=True).rstrip())
compare(here)
