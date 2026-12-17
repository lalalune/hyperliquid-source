"""Static #115 state initialization and named-checkpoint frame oracle."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[1]
ROOT = ITEMS.parents[1]
KEYS = ITEMS / "RE-009-node115-checkpoint-to-root-slots"
SPEC = importlib.util.spec_from_file_location(
    "abci_execution", ITEMS / "RE-009-node115-abci-checkpoint-execution/verify.py")
elf = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(elf)
require = elf.require

WRITERS = {
    0x26A2810: 0x22EBDC0,
    0x4E4AF80: 0x5480950,
    0x4E4B3F0: 0x5481900,
    0x4E4B860: 0x5480950,
}


def instructions(t, start, body):
    return [(i.address, i.mnemonic + " " + i.op_str) for i in t.disassemble(start, body)]


def wrapper(t, start, body):
    direct = start == 0x4E4B860
    require(len(body) == (960 if direct else 1134), "wrong wrapper extent")
    ops = instructions(t, start, body)
    writer = WRITERS[start]
    call, = [j for j, (_, op) in enumerate(ops) if op == f"call {writer:#x}"]
    v, cfg = (0x70, 0) if direct else (0x78, 0x10)
    expected = [
        f"mov qword ptr [rsp + {v:#x}], 0",
        f"mov qword ptr [rsp + {v+8:#x}], 1",
        f"mov qword ptr [rsp + {v+16:#x}], 0",
        f"lea rax, [rsp + {v:#x}]",
        "mov qword ptr [rsp], rax" if direct else "mov qword ptr [rsp + 0x10], rax",
        "mov dword ptr [rsp + 8], 0x1000400" if direct else "mov dword ptr [rsp + 0x18], 0x1000400",
        f"mov byte ptr [rsp + {cfg+12:#x}], 0",
        "lea rdi, [rsp + 0x20]" if direct else "lea rdi, [rsp + 0x28]",
        f"lea rsi, [rsp + {cfg+200:#x}]",
        "mov rdx, rsp" if direct else "lea rdx, [rsp + 0x10]",
    ]
    require([op for _, op in ops[call-10:call]] == expected, "buffer or configuration")
    require("cmp byte ptr [rdx + 0xb], 0" == dict(
        instructions(t, writer, t.body(writer)))[writer+0x1e], "named mode")
    return dict(start=hex(start), size=len(body), sha256=elf.sha(body),
                vector_store=hex(ops[call-10][0]), vector_offset=v,
                option_store=hex(ops[call-5][0]), serializer_offset=cfg,
                call=hex(ops[call][0]), writer=hex(writer))


def frame(rows):
    # Independent reference stream. Each caller-supplied value is its
    # compact capture pointer index, encoded as a positive fixint.
    def key(name):
        data = name.encode("ascii")
        n = len(data)
        return (bytes([160+n]) if n < 32 else bytes([217, n])) + data

    order = [("locus", i) for i in range(17)] + [("exchange", i) for i in range(1, 59)]
    require([(r["scope"], r["index"]) for r in rows] == order, "field order")
    require(rows[16]["key"] == "aux", "missing trailer")
    out = bytearray(b"\x81" + key("exchange") + b"\xde\x00\x3b" + key("locus") + b"\xde\0\x11")
    for pos, row in enumerate(rows):
        out.extend(key(row["key"]))
        out.append(pos if pos < 16 else 0x90 if pos == 16 else pos-1)
    return bytes(out)


def evidence(t):
    subprocess.run([sys.executable, "-B", str(KEYS / "verify.py")], cwd=ROOT, check=True)
    records = (KEYS / "records.json").read_bytes()
    fixture = frame(json.loads(records))
    funcs = {}
    for start, checks in (
        (0x57CE100, {0x57CE117: "xor al, 0xdf", 0x57CE11F: "mov ebp, 0x80",
                     0x57CE275: "rol bx, 8", 0x57CE27D: "mov word ptr [rax + rsi], bx"}),
        (0x57CEBA0, {0x57CEBBF: "mov ebp, 0x90"}),
        (0x57CF860, {0x57CF876: "cmp edx, 0x20", 0x57CF87F: "mov bl, 0xa0",
                     0x57CF88D: "mov bl, 0xd9"}),
        (0x57D0B20, {0x57D0B4D: "or sil, 0xa0", 0x57D0B5C: "or sil, 0x80",
                     0x57D0B67: "or sil, 0x90"}),
    ):
        body = t.body(start)
        ops = dict(instructions(t, start, body))
        require(all(ops[k] == op for k, op in checks.items()), "marker or byte order")
        if start != 0x57D0B20:
            require("call 0x57d0b20" in ops.values(), "marker call")
        funcs[hex(start)] = dict(size=len(body), sha256=elf.sha(body))
    for start in (0x5480950, 0x5481900):
        ops = dict(instructions(t, start, t.body(start)))
        for offset, count in ((0x2a, 1), (0xa6, 59), (0x108, 17)):
            require(ops[start+offset] == f"mov edx, {hex(count) if count > 9 else count}"
                    and ops[start+offset+5] == "call 0x57ce100", "map count")
    return dict(target_sha256=elf.SHA, wrappers=[wrapper(t, s, t.body(s)) for s in WRITERS],
                helpers=funcs, keys_sha256=elf.sha(records), fixture_bytes=len(fixture),
                fixture_sha256=elf.sha(fixture)), fixture


def verify(records, fixture):
    expected, wire = evidence(elf.Target())
    require(records == expected and fixture == wire, "checkpoint evidence mismatch")


if __name__ == "__main__":
    verify(json.loads((HERE / "records.json").read_bytes()), (HERE / "index-values.rmp").read_bytes())
    print(elf.SHA, "4 wrapper initializers, 2 named layouts, 74 synthetic child values")
