"""RE-008. Compile standalone Rust twice and compare the unmodified section."""
from pathlib import Path
from subprocess import check_output as run
from tempfile import TemporaryDirectory
from hashlib import sha256
import json
import runpy
import sys

source = Path("src/node115-consensus/src/voting/proposal_ring.rs")
packet = Path(__file__).resolve().parent
start, end = 0x24cdc30, 0x24cdc96


def compile_body(text):
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / source.name).write_text(text, encoding="utf-8")
        run(["rustc", "+1.95.0", "--edition=2024", "-O", "--crate-type", "rlib", source.name], cwd=tmp)
        run(["ar", "x", "libproposal_ring.rlib"], cwd=tmp)
        found = []
        for obj in folder.glob("*.o"):
            for line in run(["objdump", "-h", obj], text=True).splitlines():
                if ".text." in line and "proposal_iter" in line:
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
_, negative = compile_body(src.replace("Iter<'_, ProposalRecord>", "(&[ProposalRecord], &[ProposalRecord])").replace("rows.iter()", "rows.as_slices()").replace("vec_deque::Iter",""))
print("slice pair control",len(negative),negative.hex())
r = runpy.run_path(str(packet.parent / "ancestor-batch-exclusion/trace.py"))
edges = {
    0x2e145b9: ("lea","rsi, [r13 + 0x280]"),
    0x2e145c8: ("call","0x24cdc30"),
    0x2e145ed: ("mov","eax, 2"),
    0x2e146dc: ("jne","0x2e1473a"),
    0x2e14728: ("lea","rcx, [rax + 0x78]"),
    0x2e14734: ("lea","rdx, [rax + 0x20]"),
    0x2e147fc: ("je","0x2e146d0"),
    0x2e14995: ("jne","0x2e146d0"),
    0x2e14a68: ("jb","0x2e146d0"),
    0x2e14a73: ("mov","rax, qword ptr [rcx + 0x48]"),
    0x2e14a77: ("mov","r14, qword ptr [rcx + 0x50]"),
    0x2e14a7b: ("mov","r12, qword ptr [rax + 0x20]"),
}
r["record"]([(0x2e13ea0,0x2e153c9),(start,end)],
            [(start,end),(0x2e145b9,0x2e14826),(0x2e14993,0x2e14ade)],
            edges,[(addr,-1) for addr in edges])
off = start-r["va"]+r["offset"]
target = r["data"][off:off+end-start]
assert negative != target and body == target
for i in range(len(body)):
    changed = bytearray(body)
    changed[i] ^= 1
    assert changed != target
print("exact", len(body), "bytes, rejected", len(body), "single-byte mutations")
record = dict(target_sha256=r["digest"], start=start, end=end, size=len(body), file_offset=off,
              label=label, component="consensus", dependency="rust-alloc", source=str(source),
              source_sha256=sha256(source.read_bytes()).hexdigest(), body_sha256=sha256(body).hexdigest(),
              compiler_offset=0, compiler_hex="compiler.hex", raw_equal=True, masks=[], relocations=[],
              caller=0x2e145c8, builds=2, slice_pair_control_size=len(negative))
for name, content in [("compiler.hex",body.hex()),("body.json",json.dumps(record,indent=2))]:
    path = packet / name
    if sys.argv[2:] == ["--emit"]:
        path.write_text(content+"\n", encoding="utf-8")
    else:
        assert path.read_text(encoding="utf-8") == content+"\n"

raw = run([sys.argv[1]])
seen = set()
wraps = 0
for line in raw.decode().splitlines():
    cap, head, length, first, rest = line.split(' ',4)
    cap,head,length,first = map(int,(cap,head,length,first))
    reads, pos = json.JSONDecoder().raw_decode(rest)
    ids, _ = json.JSONDecoder().raw_decode(rest[pos:].lstrip())
    mark = int(line.split()[-1])
    seen.add((cap,head,length))
    tail = min(cap-head,length)
    assert tail == first
    wraps += tail < length
    indices = list(range(head,head+tail)) + list(range(length-tail))
    live = [i for i in indices if i != 2 and i%5+10 >= 11 and i != 3]
    assert reads == [1000+i for i in live]
    result = []
    total = 0
    for i in sorted(live,key=lambda i:i%5):
        total += 5000000 if i == 11 else 1
        if total > 5000000: break
        result.append(i)
    assert ids == result and mark == 7 + bool(result)
assert seen == {(c,h,n) for c in (1,2,3,5,11,21,101) for h in range(c) for n in range(c+1)}
print('matched',len(seen),'wrapped',wraps,'stdout sha256',sha256(raw).hexdigest())
