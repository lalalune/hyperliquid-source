"""Compare promoted and address-taken error destructors on #115."""
import runpy
import struct
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent
h = runpy.run_path(str(root.parent / "scope-release-5ce8660/replay.py"))
window, edge, slot, controls = (h[k] for k in ("window", "edge", "slot", "controls"))
slot(0x64df4a0, 0x635de30)
edge(0x63f0a50, 0x64ee178)
line, = [x for x in h["relocs"].splitlines() if x.startswith("00000000064ee178 ")]
if not (line.split()[2:] == ["R_X86_64_JUMP_SLOT", "0000000000000000", "_Unwind_Resume@GCC_3.0", "+", "0"]):
    raise AssertionError()
print(line)
for delta, start, fde in [(0, 0x5cf1a20, 0x72d2e8), (3, 0x5cee460, 0x72cd0c)]:
    target = h["body"](start, start + 206 + delta, "w20-unattributed-b")
    flags = ["--cfg", "pointer"] if delta else []
    for tuned in [False, True]:
        obj = h["build"]("../" + root.name + "/error.rs", flags + (
            ["-Cllvm-args=-inline-cold-callsite-threshold=500"] if tuned else []))
        sec, = [s for s in obj.iter_sections() if s.name.startswith(".text._ZN4core3ptr42drop_in_place$LT$std..io..error..Error$GT$")]
        print(sec.name, len(sec.data()), sec.data().hex())
        if not tuned:
            if not (len(sec.data()) == 170 + delta):
                raise AssertionError()
    spec = [(i + delta, 9, "release", 0x64df4a0) for i in (104, 131, 178, 194)]
    spec.append((202 + delta, 4, "_Unwind_Resume", 0x63f0a50))
    h["compare"](obj, sec.name[6:], start, target, spec)
    if not (any(x.startswith(f"{fde:08x} ") and f"pc={start:016x}.." in x for x in h["frames"].splitlines())):
        raise AssertionError()
    field = h["target"].get_section_by_name(".eh_frame")["sh_addr"] + fde + 17
    if not (window(field-1, 1) == b"\x04"):
        raise AssertionError()
    addr = field + struct.unpack("<i", window(field, 4))[0]
    table = obj.get_section_by_name(".gcc_except_table" + sec.name[5:]).data()
    print("LSDA", hex(addr), table.hex(), "cleanup", hex(start+135+delta))
    if not (table[:9] == bytes([255,255,1,10,59+delta,5,135+delta,1,0])):
        raise AssertionError()
    controls(table, window(addr, len(table)))

for a, offset, entry, end, key in [
    (0x5cf3100, 16, 0x5cf3090, 0x5cf3183, "rust-vendor-w5-rust-std"),
    (0x5cf18b0, 32, 0x5cf17c0, 0x5cf1934, "rust-vendor-w5-rust-core"),
]:
    data = h["body"](entry, end, key)
    if not (data[:a-entry].count(bytes.fromhex("4c8d6424")+bytes([offset])) == 1):
        raise AssertionError()
    controls(bytes.fromhex("41ffd58b1889d848c1e3204883cb0248c74424") + bytes([offset-8])
             + bytes.fromhex("0100000048895c24") + bytes([offset])
             + bytes.fromhex("83f80475184c89e7"), window(a, 37))
    edge(a+37, 0x5cee460)
    if not (window(a+42,5) == bytes.fromhex("4c89f1eba1")):
        raise AssertionError()
    call = a + (71 if offset == 16 else 72)
    controls(bytes.fromhex("498b7e084885ff7405"), window(call-9,9))
    edge(call, 0x5cf1a20)
    if not (window(call+5,4) == window(end-12,4) == bytes.fromhex("49895e08")):
        raise AssertionError()
    edge(end-5, 0x63f0a50)

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/"fixture"
    subprocess.run(["rustc","--edition=2021","--test",root/"error.rs","-o",exe],check=True)
    subprocess.run([exe,"--quiet"],check=True,capture_output=True)
    print("12 replacement cases including six unwind paths passed")
