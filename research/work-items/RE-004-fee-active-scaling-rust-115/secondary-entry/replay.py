"""#115 static distributor and independently compiled Rust replay. MIT."""
import collections
import itertools
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

q = Path(__file__).resolve().parent
d = q.parent
sys.path.insert(0, str(d / "overflow-unwind"))
from check import decode, sha, v, md
from capstone import CS_AC_WRITE, CS_OP_MEM, CS_GRP_JUMP


def compare(packet, cases, old, new):
    data = "".join(" ".join(map(str, w))+"\n" for w, _ in cases).encode()
    expected = [e for _, e in cases]
    print("cases", len(cases), sha(data), "expected", sha(("\n".join(expected)+"\n").encode()))
    print(subprocess.check_output(["rustc", "-Vv"]).decode().strip())
    src = Path("src/node115-fee-active-scaling/lib.rs")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = tmp + "/libnode115_fee_active_scaling.rlib"
        exe = tmp + "/driver"
        for opt, mutant in [(0, False), (3, False), (3, True)]:
            flags = ["rustc", "--edition=2021", "-C", f"opt-level={opt}"]
            source = src
            if mutant:
                source = Path(tmp) / "mutant.rs"
                assert src.read_text(encoding="utf-8").count(old) == 1
                source.write_text(src.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")
            subprocess.run(flags + ["--crate-name=node115_fee_active_scaling", "--crate-type=rlib",
                                    source, "-o", lib], check=True)
            subprocess.run(flags + [packet / "driver.rs", "--extern",
                                    "node115_fee_active_scaling="+lib, "-o", exe], check=True)
            out = subprocess.check_output([exe], input=data)
            errors = [(i, a, b) for i, (a, b) in enumerate(zip(
                out.decode().splitlines(), expected, strict=True)) if a != b]
            print("opt", opt, "mutant", mutant, sha(out), "errors", len(errors), errors[:1])
            assert bool(errors) == mutant


def audit(body):
    todo = [(0x3c1ae50, False)]
    seen, fields = set(), set()
    while todo:
        pc, live = todo.pop()
        if (pc, live) in seen:
            continue
        seen.add((pc, live))
        i = body[pc]
        if live:
            for op in i.operands:
                if op.type == CS_OP_MEM and i.reg_name(op.mem.base) == "r15":
                    assert not op.mem.index and not op.access & CS_AC_WRITE
                    fields.add((pc, op.mem.disp))
        if pc == 0x3c1ae61:
            assert i.op_str == "r15, rcx"
            live = True
        if pc in (0x3c1b1d9, 0x3c1b328):
            live = False
        if i.group(CS_GRP_JUMP):
            todo.append((i.operands[0].imm, live))
        if i.mnemonic not in ("jmp", "ret"):
            todo.append((pc+i.size, live))
    assert {pc for pc, _ in seen} == set(body)
    print("visited", len(body), "record operands", [(hex(pc), hex(k)) for pc,k in sorted(fields)])
    assert {k for _, k in fields} == {0,8,16,40,48,56,64,72,96,104,112}


def main():
    start, end = v.fde(0x3c1ae50)
    assert (start, end) == (0x3c1ae50, 0x3c1b378)
    body = decode(start, end)
    audit(body)
    pc = 0x3c1b13e
    broken = bytearray(body[pc].bytes)
    assert broken[1] == 0x8b
    broken[1] = 0x89
    try:
        audit({**body, pc: next(md.disasm(bytes(broken), pc))})
    except AssertionError:
        print("rejected load -> store", broken.hex())
    else:
        raise AssertionError("header write accepted")
    assert [body[x].mnemonic for x in (0x3c1af62,0x3c1b127,0x3c1b134,0x3c1b1d3)] == [
        "jno", "jo", "je", "je"]
    assert body[0x3c1b315].op_str == "0x3c1a250"
    assert body[0x3c1b146].op_str == "rbx, 5"
    for a, b in [(0x3c1a250,0x3c1a29d),(0x4717440,0x47174b9)]:
        assert v.fde(a)[0] == a
        decode(a,b)
    cases = []
    counts = collections.Counter()

    def add(words, kind, buf):
        if kind != "R":
            result = dict(A="FirstDiagnostic", I="InnerDiagnostic", L="LastDiagnostic")[kind]
        else:
            # OF for 0 - header detects signed negation overflow.
            header, cursor, length, total = struct.unpack_from("<qQQQ", buf, 40)
            if -header >= 2**63 or total == 0:
                result = "skip"
            else:
                end = (cursor + (length << 5)) % 2**64
                result = f"{cursor} {end} {total} {buf[72:92].hex()}"
        counts[result.split()[0] if " " not in result else "dispatch"] += 1
        cases.append((words, result))

    def read(name):
        return map(json.loads, (d / name).read_text(encoding="utf-8").splitlines())

    for (raw, _), (kind, out) in zip(read("inputs.jsonl"), read("expected.jsonl"), strict=True):
        add(struct.unpack("<15Q", bytes.fromhex(raw)), kind,
            bytes.fromhex(out.replace("?", "0")) if kind == "R" else None)
    assert len(cases) == 4691
    for tag, count, ptr, rows, total in itertools.product(
            [0,1], [0,1,2**63,2**63+1], [0,2**64-16], [0,1,2**59,2**59+1,2**64-1],
            [0,1,(2**64-1)//100]):
        w = [tag,0,0,0,0,count,ptr,rows,total,1,2,3,0,0,0]
        buf = struct.pack("<15Q", *w[:8], total*100, *w[9:])
        add(w, "R", buf)
    print(dict(counts))
    compare(q, cases, "let rows = scaled_word(&obs, 0x38)", "let rows = scaled_word(&obs, 0x28)")


if __name__ == "__main__":
    main()
