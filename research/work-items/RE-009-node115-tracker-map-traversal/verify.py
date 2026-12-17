#!/usr/bin/env python3
"""RE-009: bind the ring and tree arms of the #115 tracker map visitors.

Reads artifacts/node/115/hl-node as data (never executes it). For each of the
nine map visitors reached from root slots 32, 56 and 57 it binds the indexed
.eh_frame FDE, decodes it with Capstone and normalizes the container dispatch
block and the element loop. All nine must reduce to one shared template; the
element stride and value offset are computed from the instructions. The ring
arm is then replayed with 64-bit arithmetic against the host model in
reference.py. records.json and oracle.tsv are rebuilt and compared with the
committed files (`--write` regenerates them).
"""

import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]

import capstone  # noqa: E402
import reference  # noqa: E402
from elf_index import sections, unwind_index  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# visitor -> (entry stride, value offset, tree iterator, field reached in the root subtree)
VISITORS = {
    0x4DA1BA0: (0x110, 0x00, 0x5137E70, "slot 32 vtg +0x18 records"),
    0x4DA0520: (0x50, 0x08, 0x51362C0, "slot 56 inner tracker +0x18 heights"),
    0x4D9EEA0: (0x50, 0x08, 0x51362C0, "slot 57 inner tracker +0x18 heights"),
    0x4D9F620: (0x60, 0x20, 0x513CEF0, "slot 56 height record +0x00 votes"),
    0x4D9F9E0: (0x60, 0x20, 0x513CEF0, "slot 57 height record +0x00 votes"),
    0x4D9DBC0: (0x68, 0x20, 0x51373B0, "signature set +0x00 keyed"),
    0x4DA35E0: (0x60, 0x18, 0x513B200, "signature set +0x20, qrs element +0x28 by address"),
    0x4DA0160: (0x60, 0x18, 0x513B200, "qrs element +0x08 by address"),
    0x4DA2320: (0x18, 0x08, 0x5136B10, "slots 56/57 tracker +0x60 htm"),
}
RUNNER = 0x4E1BEA0
PROLOGUE = ["mov rdx, qword ptr [rdi + 0x18]", "movabs r15, 0x7ffffffffffffff8",
            "mov rbx, qword ptr [rdi]", "add r15, 8"]


class Image:
    def __init__(self):
        self.data = TARGET.read_bytes()
        if hashlib.sha256(self.data).hexdigest() != SHA256:
            raise SystemExit("target digest mismatch")
        self.sections, header = unwind_index(self.data)
        _, fdes = eh_frame_records(self.data, self.sections)
        indexed = {(row["start"], row["fde"]) for row in header}
        self.fde = {}
        for row in fdes:
            if (row["start"], row["fde"]) in indexed:
                self.fde.setdefault(row["start"], []).append(row["end"])
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def decode(self, start):
        ends = self.fde.get(start, [])
        assert len(ends) == 1, f"no unique indexed FDE at {start:#x}"
        hits = [s for s in sections(self.data)
                if s["type"] != 8 and s["address"] <= start and ends[0] <= s["address"] + s["size"]]
        assert len(hits) == 1
        off = hits[0]["offset"] + start - hits[0]["address"]
        raw = self.data[off:off + ends[0] - start]
        return ends[0], hashlib.sha256(raw).hexdigest(), list(self.md.disasm(raw, start))


def text(ins):
    return f"{ins.mnemonic} {ins.op_str}".strip()


def find(insns, pattern, after=0):
    return next(k for k in range(after, len(insns)) if re.fullmatch(pattern, text(insns[k])))


def scale(block):
    """Multiplier of each address register built from an index register and the
    buffer pointer in rax. Returns {register: (index origin, multiplier)}."""
    mult, origin, out = {"rcx": 1, "rbx": 1, "rdx": 1}, {"rcx": "rcx", "rbx": "rbx", "rdx": "rdx"}, {}
    for ins in block:
        t = text(ins)
        if m := re.fullmatch(r"imul (\w+), (\w+), (0x[0-9a-f]+|\d+)", t):
            mult[m[1]], origin[m[1]] = mult[m[2]] * int(m[3], 0), origin[m[2]]
        elif m := re.fullmatch(r"lea (\w+), \[rax \+ (\w+)\*(\d)\]", t):
            out[m[1]] = (origin[m[2]], mult[m[2]] * int(m[3]))
        elif (m := re.fullmatch(r"lea (\w+), \[(\w+) \+ (\w+)\*(\d)\]", t)) and m[2] == m[3]:
            mult[m[1]], origin[m[1]] = mult[m[2]] * (int(m[4]) + 1), origin[m[2]]
        elif m := re.fullmatch(r"shl (\w+), (\d+)", t):
            mult[m[1]] <<= int(m[2])
        elif m := re.fullmatch(r"add (\w+), rax", t):
            out[m[1]] = (origin[m[1]], mult[m[1]])
        else:
            raise AssertionError(f"unexpected scaling instruction {t}")
    return out


def labelled(window, collapse):
    """Instruction texts with in-window branch targets replaced by labels.
    `collapse` maps window indexes to a replacement token (or None to drop)."""
    tokens, where = [], {}
    for k, ins in enumerate(window):
        where[ins.address] = len(tokens)
        if k in collapse:
            if collapse[k] is not None:
                tokens.append(collapse[k])
            continue
        tokens.append(text(ins))
    out = []
    for t in tokens:
        if m := re.fullmatch(r"(j\w+) (0x[0-9a-f]+)", t):
            t = f"{m[1]} L{where[int(m[2], 16)]}" if int(m[2], 16) in where else f"{m[1]} OUT"
        out.append(t)
    return out


def analyse(img, start):
    end, digest, insns = img.decode(start)
    k = 0
    for want in PROLOGUE:  # ordered, exact
        k = find(insns, re.escape(want), k) + 1
    a = find(insns, r"cmp rbx, r15", k)
    base = find(insns, re.escape("mov rax, qword ptr [rdi + 8]"), find(insns, r"xor edx, edx", a + 20))
    state = find(insns, r"mov (e[ds]i), 2", base)
    reg = "r" + text(insns[state])[5:7]
    other = {"rdi": "rsi", "rsi": "rdi"}[reg]
    window = insns[a:state + 10]
    stores = [text(i) for i in insns[state + 1:state + 10]]
    scaled = scale(insns[base + 1:state])
    assert len(scaled) == 3 and len({m for _, m in scaled.values()}) == 1, scaled
    stride = next(iter(scaled.values()))[1]
    by_origin = {o: r for r, (o, _) in scaled.items()}
    assert stores == [f"mov qword ptr [rsp + 0x40], {reg}", f"mov qword ptr [rsp + 0x48], {by_origin['rcx']}",
                      f"mov qword ptr [rsp + 0x50], {by_origin['rbx']}", "mov qword ptr [rsp + 0x58], rax",
                      f"mov qword ptr [rsp + 0x60], {by_origin['rdx']}", "mov qword ptr [rsp + 0x68], 0",
                      f"mov qword ptr [rsp + 0x70], {by_origin['rbx']}", "mov qword ptr [rsp + 0x78], rax",
                      "mov qword ptr [rsp + 0x80], r8"], (hex(start), stores)
    swap = {re.sub(r"^r", "e", reg): "eS", re.sub(r"^r", "e", other): "eZ", reg: "rS", other: "rZ"}

    def rename(t):
        if re.fullmatch(r"xor (e[ds]i), \1|mov (r[ds]i), rdx|mov (e[ds]i), 2", t):
            return re.sub(r"\b[re][ds]i\b", lambda m: swap[m[0]], t)
        return t

    collapse = {i - a: None for i in range(base + 2, state)}
    collapse[base + 1 - a] = "SCALE first, end1, end2 by STRIDE"
    collapse.update({i - a: "STORE state, first, end1, buffer, end2, 0, end1, buffer, count"
                     if i == state + 1 else None for i in range(state + 1, state + 10)})
    dispatch = [rename(t) for t in labelled(window, collapse)]

    loop_at = find(insns, rf"cmp {reg}, 2", state)
    call_at = find(insns, r"call 0x[0-9a-f]+", loop_at)
    loop = insns[loop_at:call_at + 1]
    advance = find(loop, r"lea rax, \[r13 \+ (0x[0-9a-f]+|\d+)\]")
    value = find(loop, r"lea rbp, \[r13 \+ (0x[0-9a-f]+|\d+)\]|mov rbp, r13", advance)
    assert int(re.search(r"\+ (\w+)\]", text(loop[advance]))[1], 0) == stride
    m = re.search(r"\+ (\w+)\]", text(loop[value]))
    offset = int(m[1], 0) if m else 0
    iterator = int(text(loop[-1]).split()[1], 16)
    body = labelled(loop, {0: "cmp rS, 2", advance: "lea rax, [r13 + STRIDE]",
                           value: "rbp = r13 + VALUE_OFFSET", len(loop) - 1: "call TREE_ITERATOR"})
    body = [t for t in body if not t.startswith("nop")]
    runner = [i.address for i in insns if text(i) == f"call {RUNNER:#x}"]
    return {
        "fde_end": f"{end:#x}", "sha256": digest, "instructions": len(insns),
        "dispatch_at": f"{insns[a].address:#x}", "state_register": reg, "stride": f"{stride:#x}",
        "loop_at": f"{insns[loop_at].address:#x}", "value_offset": f"{offset:#x}",
        "tree_iterator": f"{iterator:#x}", "runner_calls": [f"{x:#x}" for x in runner],
    }, dispatch, body


def build(img):
    visitors, templates = {}, {}
    for start in VISITORS:
        row, dispatch, loop = analyse(img, start)
        visitors[f"{start:#x}"] = row
        for name, value in (("dispatch", dispatch), ("loop", loop)):
            templates.setdefault(name, value)
            assert templates[name] == value, (hex(start), name, value)
    return {"target": {"path": "artifacts/node/115/hl-node", "sha256": SHA256},
            "capstone": capstone.__version__, "visitors": visitors, "templates": templates}


def check(records):
    for start, (stride, offset, iterator, _) in VISITORS.items():
        row = records["visitors"][f"{start:#x}"]
        assert (int(row["stride"], 16), int(row["value_offset"], 16), int(row["tree_iterator"], 16)) == \
            (stride, offset, iterator), (hex(start), row)
        assert len(row["runner_calls"]) == 1, hex(start)
    # The ring arm: 64-bit replay against the host model, on every small layout.
    accepted = rejected = 0
    for cap, head, length in reference.cases(7):
        native = reference.native_indices(cap, head, length)
        model = reference.visit_indices(cap, head, length)
        if model is None:
            assert any(i >= cap for i in native) or len(set(native)) != len(native), (cap, head, length)
            rejected += 1
        else:
            assert native == model and all(i < cap for i in native), (cap, head, length)
            accepted += 1
    # Controls: physical order differs from visit order once the ring wraps.
    assert reference.visit_indices(4, 3, 3) == [3, 0, 1] != sorted([3, 0, 1])
    assert reference.visit_indices(4, 5, 4) == [1, 2, 3, 0]  # head normalized once
    assert reference.visit_indices(4, 9, 1) is None  # head - capacity still beyond the backing
    return accepted, rejected


def control(img):
    """The template is selective: the qrs vector visitor 0x5ab9e60 (contiguous
    elements, no ring/tree arms) does not reduce to it."""
    try:
        analyse(img, 0x5AB9E60)
    except (StopIteration, AssertionError, KeyError):
        return
    raise AssertionError("vector visitor matched the map template")


def main():
    img = Image()
    control(img)
    records = build(img)
    oracle = "\n".join(reference.oracle_lines()) + "\n"
    if "--write" in sys.argv[1:]:
        (HERE / "records.json").write_text(json.dumps(records, indent=1, sort_keys=True) + "\n")
        (HERE / "oracle.tsv").write_text(oracle)
    assert json.loads((HERE / "records.json").read_text()) == records, "records.json differs"
    assert (HERE / "oracle.tsv").read_text() == oracle, "oracle.tsv differs"
    accepted, rejected = check(records)
    print(f"PASS: node #115 SHA-256 {SHA256}")
    print(f"PASS: {len(VISITORS)} map visitors share one dispatch template "
          f"({len(records['templates']['dispatch'])} tokens) and one loop template "
          f"({len(records['templates']['loop'])} tokens); strides, value offsets and iterators match; "
          f"vector visitor 0x5ab9e60 rejected")
    print(f"PASS: ring replay agrees on {accepted} accepted layouts; {rejected} rejected layouts leave "
          f"the backing or repeat a slot; {oracle.count(chr(10))} oracle lines reproduced")


if __name__ == "__main__":
    main()
