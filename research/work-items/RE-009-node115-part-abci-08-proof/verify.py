"""Run from repository root. Only independently compiled Rust is executed."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records, sections

if not __debug__:
    raise RuntimeError("run without -O")

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLERS = (0x5480950, 0x5481900)
CTX, MAP, SEQ, KEY, MARK = 0x4d93030, 0x57ce100, 0x57ceba0, 0x57cf860, 0x57d0b20
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == SHA
print(SHA, "capstone", cs.__version__, "python", sys.version.split()[0])
secs = sections(data)
ends = {f["start"]: f["end"] for f in eh_frame_records(data, secs)[1]}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    s, = [s for s in secs if s["type"] != 8 and s["flags"] & 2
          and s["address"] <= va and va + size <= s["address"] + s["size"]]
    off = va - s["address"] + s["offset"]
    return data[off:off + size]


def decode(start, body):
    code = {i.address: i for i in md.disasm(body, start)}
    last = code[max(code)]
    assert last.address + last.size == ends[start]
    return code


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


codes = {}
for start in (*CALLERS, CTX, MAP, SEQ, KEY, MARK):
    body = read(start, ends[start] - start)
    codes[start] = decode(start, body)
    print(f"FDE {start:x}..{ends[start]:x}", len(body), hashlib.sha256(body).hexdigest())

# Qualify the fixed and 16-bit header rules at both writer primitives.
for writer, fixed, wide in [(MAP, 0x80, 0xde), (SEQ, 0x90, 0xdc)]:
    for off, op in [(14, "cmp edx, 0x10000"), (20, "setb al"),
                    (23, f"xor al, {wide+1:#x}"), (25, "cmp edx, 0x10"),
                    (31, f"mov ebp, {fixed:#x}"), (36, "cmovae ebp, eax"),
                    (77, f"call {MARK:#x}"), (0x175, "rol bx, 8"),
                    (0x17d, "mov word ptr [rax + rsi], bx")]:
        i = codes[writer][writer + off]
        show(i)
        assert i.mnemonic + " " + i.op_str == op
for off, val in [(0x2d, 0xa0), (0x3c, 0x80), (0x47, 0x90)]:
    i = codes[MARK][MARK + off]
    show(i)
    assert i.mnemonic == "or" and i.op_str == f"sil, {val:#x}"


def prefix(start, code, mode, verbose=False):
    # Follow direct edges under the documented successful-return predicates.
    # This is a call-site check, not an evaluator for arbitrary instructions.
    pc = start
    out = bytearray()
    calls = []
    path = []
    for _ in range(130):
        i = code[pc]
        pc += i.size
        m, op = i.mnemonic, i.op_str
        if verbose and (m in ("call", "cmp", "je", "jne", "lea") or
                        op.startswith(("edx,", "r15,", "r14,"))):
            show(i)
        if m == "cmp":
            left, right = op.split(", ")
            if left in ("byte ptr [rdx + 0xb]", "byte ptr [r14 + 0xb]"):
                equal = mode == int(right, 0)
            else:
                assert left == "rax" and right == ("r12" if calls[-1] == CTX else "2")
                equal = True
        elif m in ("je", "jne"):
            assert path[-1].mnemonic == "cmp"
            if equal == (m == "je"):
                pc = i.operands[0].imm
        elif m == "mov" and op.startswith("edx, "):
            count = i.operands[1].imm
        elif m == "lea" and op.startswith("rsi, [rip"):
            key_va = pc + i.operands[1].mem.disp
        elif m == "call":
            target = i.operands[0].imm
            if target == KEY:
                assert mode and count < 32 and path[-1].op_str == "rdi, r14"
                key = read(key_va, count)
                if verbose:
                    print(f"literal {key_va:x} {key!r}")
                if calls[-1] == CTX:
                    assert key == b"cls"
                    break
                out += bytes([0xa0 | count]) + key
            elif target == CTX:
                assert i.address == start + 0x177
                assert all(j.mnemonic == "mov" for j in path[-3:])
                assert [j.op_str for j in path[-3:]] == ["rdi, rsp", "rsi, r15", "rdx, r14"]
                assert [j.op_str for j in path if j.op_str.startswith("r15,")] == [
                    "r15, rsi", "r15, qword ptr [r15]"]
            else:
                assert target == (MAP if mode else SEQ)
                assert path[-2].op_str == "rsi, r14"
                if count < 16:
                    out.append((0x80 if mode else 0x90) | count)
                else:
                    out.append(0xde if mode else 0xdc)
                    out.extend(count.to_bytes(2, "big"))
            calls.append(target)
        elif m == "lea" and op.startswith("r8,"):
            assert not mode and calls[-1] == CTX
            assert op == ("r8, [r15 + 0x7c0]" if start == CALLERS[0] else "r8, [r15 + 0x1330]")
            break
        else:
            assert m in ("mov", "movabs", "sub", "push")
        path.append(i)
    else:
        raise AssertionError("missing next field")
    assert path[5].op_str == "r14, rdx"
    assert path[8].op_str == "r12, 0x8000000000000004"
    assert calls == ([MAP, KEY] * 3 if mode else [SEQ] * 3) + [CTX]
    return bytes(out)


prefixes = {}
for mode in (0, 1):
    a, b = [prefix(s, codes[s], mode, True) for s in CALLERS]
    assert a == b
    prefixes[mode] = a
    print("prefix", mode, len(a), a.hex())

fixtures = Path("research/work-items/RE-009-ctx-encoder-115/frozen-wire-cases.json").read_bytes()
assert hashlib.sha256(fixtures).hexdigest() == "2c6c20be919e243915524a211804ddd5b1c8abc4c9cf2b97ff4f875113922d71"


def literal(k, v):
    if k == "hardfork":
        return "Hardfork{version:%d,round:%d}" % (v["version"], v["round"])
    if k == "tx_index":
        return "None" if v is None else f"Some({v})"
    if k in ("time", "prev_time"):
        return "Timestamp{packed_date:%d,seconds:%d,nanos:%d}" % tuple(v)
    return json.dumps(v, sort_keys=True)


src = Path("src/node115-context-encoder/src/lib.rs").resolve()
module = src.with_name("checkpoint.rs")
driver = [f'#[path="{module}"] mod checkpoint; use checkpoint::checkpoint_through_context;',
          'use node115_context_encoder::*; fn main(){']
expected = []
for case in json.loads(fixtures)["cases"]:
    mode = case["mode"]
    assert mode in ("sequence", "map")
    fields = ",".join(f"{k}:{literal(k,v)}" for k, v in case["context"].items())
    driver.append(f'let c = Context{{{fields}}}; let mode = Mode::{mode.title()};')
    driver.append('for b in checkpoint_through_context(&c,mode).unwrap(){print!("{b:02x}");} println!();')
    expected.append(prefixes[mode == "map"].hex() + case["expectedHex"])
driver.append("}")
with tempfile.TemporaryDirectory(dir="work") as d:
    file = Path(d) / "probe.rs"
    file.write_text("\n".join(driver))
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"], text=True).strip())
    lib = Path(d) / "libnode115_context_encoder.rlib"
    subprocess.run(rust + ["--edition=2024", "-O", "--crate-type=rlib", "--crate-name",
                           "node115_context_encoder", str(src), "-o", str(lib)], check=True)
    subprocess.run(rust + ["--edition=2024", "-O", "--extern",
                           f"node115_context_encoder={lib}", str(file),
                           "-o", str(file.with_suffix(""))], check=True)
    actual = subprocess.check_output([str(file.with_suffix(""))], text=True).splitlines()
assert actual == expected and len(actual) == 32
print("PASS 32 fragments", sum(len(x)//2 for x in actual), "bytes")

# Mutate the actual map count operand, bypassing digest validation only here.
s = CALLERS[0]
bad = bytearray(read(s, ends[s] - s))
assert bad[0x54809f6 - s + 1] == 59
bad[0x54809f6 - s + 1] = 58
corrupt = decode(s, bytes(bad))
changed = prefix(s, corrupt, 1)
assert prefix(s, corrupt, 0) == prefixes[0]
mismatches = sum(x.startswith(prefixes[1].hex()) and not x.startswith(changed.hex()) for x in actual)
assert mismatches == 16
print("REJECT 54809f7 59->58", changed.hex(), "16 map mismatches, sequence unchanged")
