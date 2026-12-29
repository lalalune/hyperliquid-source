"""RE-008. Compile standalone Rust twice and compare the unmodified section."""
from pathlib import Path
from subprocess import check_output as run
from tempfile import TemporaryDirectory
from hashlib import sha256
import json
import runpy
import sys

source = Path("src/node115-consensus/src/voting/proposal_order.rs")
packet = Path(__file__).resolve().parent
start, end = 0x26d3cc0, 0x26d3e04


def compile_body(text):
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / source.name).write_text(text, encoding="utf-8")
        run(["rustc", "+1.95.0", "--edition=2024", "-O", "--crate-type", "rlib", source.name], cwd=tmp)
        run(["ar", "x", "libproposal_order.rlib"], cwd=tmp)
        found = []
        for obj in folder.glob("*.o"):
            for line in run(["objdump", "-h", obj], text=True).splitlines():
                if ".text." in line and "insertion_sort_shift_left" in line:
                    name = line.split()[1]
                    reloc = run(["objdump", "-r", "-j", name, obj], text=True)
                    assert "RELOCATION RECORDS" not in reloc
                    run(["objcopy", "--dump-section", name+"=raw", obj], cwd=tmp)
                    found.append((name, (folder / "raw").read_bytes()))
        [result] = found
        return result


print(run(["rustc", "+1.95.0", "-Vv"], text=True).strip())
print(run(["objcopy", "--version"], text=True).splitlines()[0])
src = source.read_text(encoding="utf-8")
label, body = compile_body(src)
assert (label, body) == compile_body(src)
_, negative = compile_body(src.replace("|row| row.key", "|row| (row.key.0, row.key.1, row.key.2)"))
print("tuple control", len(negative), negative.hex())
r = runpy.run_path(str(packet.parent / "ancestor-batch-exclusion/trace.py"))
edges = {
    0x2e14acc: ("cmp", "r15, 2"),
    0x2e14ad0: ("jae", "0x2e152b5"),
    0x2e152b5: ("cmp", "r15, 0x15"),
    0x2e152b9: ("jae", "0x2e152dd"),
    0x2e152c3: ("mov", "edx, 1"),
    0x2e152cb: ("call", "0x26d3cc0"),
    0x2e152d8: ("jmp", "0x2e14ad6"),
    0x2e152e8: ("call", "qword ptr [rip + 0x36d34b2]"),
}
r["record"]([(0x2e13ea0,0x2e153c9),(start,end),(0x4f3b1f0,0x4f3b2fb)],
            [(0x2e1466d,0x2e146c4),(0x2e14a6e,0x2e14a95),(0x2e14aaf,0x2e14ade),
             (0x2e152b5,0x2e152f0),(start,end),(0x4f3b283,0x4f3b299)],
            edges,[(addr,-1) for addr in edges])
print(next(line for line in r["relocs"].splitlines() if line.startswith("00000000064e87a0 ") and
           "R_X86_64_RELATIVE" in line and line.endswith("4f3b1f0")))
off = start-r["va"]+r["offset"]
target = r["data"][off:off+end-start]
assert negative != target and body == target
for i in range(len(body)):
    changed = bytearray(body)
    changed[i] ^= 1
    assert changed != target
print("exact", len(body), "bytes, rejected", len(body), "single-byte mutations")
record = dict(target_sha256=r["digest"], start=start, end=end, size=len(body), file_offset=off,
              label=label, component="consensus", dependency="rust-core", source=str(source),
              source_sha256=sha256(source.read_bytes()).hexdigest(), body_sha256=sha256(body).hexdigest(),
              compiler_offset=0, compiler_hex="compiler.hex", raw_equal=True, masks=[], relocations=[],
              caller=0x2e152cb, builds=2, tuple_control_size=len(negative))
for name, content in [("compiler.hex",body.hex()),("body.json",json.dumps(record,indent=2))]:
    path = packet / name
    if sys.argv[1:] == ["--emit"]:
        path.write_text(content+"\n", encoding="utf-8")
    else:
        assert path.read_text(encoding="utf-8") == content+"\n"
