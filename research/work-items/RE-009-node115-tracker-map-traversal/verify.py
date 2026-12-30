#!/usr/bin/env python3
"""RE-009: bind the ring and tree arms of the #115 tracker map visitors.

Reads artifacts/node/115/hl-node as data (never executes it). Twelve map
visitors are bound to fields on the mapped paths of root slots 32, 56 and 57:
the slot 32 vtg records map, the map at +0xf0 of each record, the two sets in
that map's 0x40-byte value, and the eight slot 56/57 visitors. This is not every
map visitor under those slots: the 0xf0-byte key of the +0xf0 map (visitor
0x4719570) is not mapped, and six further visitors reached under it (runner
copy 0x41adc70) are recorded without a field. For each visitor the indexed
.eh_frame FDE is bound and decoded with Capstone; all but 0x4da3220 (another
register allocation) reduce to one dispatch and one element-loop template.
Every visitor, 0x4da3220 included, is then run on its own bytes with
tools/x86_115.py (emulate.py) on 705 ring layouts until it calls its runner;
the slots it hands over must equal the 64-bit replay in reference.py. The
tree arm is run with the visitor's tree iterator executed as well, on B-tree
node images laid out as the iterator's instructions read them: every visitor
must hand over the in-order (node, index) sequence.
records.json and oracle.tsv are rebuilt and compared with the committed files
(`--write` regenerates them).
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
import emulate  # noqa: E402
import reference  # noqa: E402
import x86_115  # noqa: E402
from elf_index import sections, unwind_index  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# visitor -> (entry stride, value offset, tree iterator, field reached in the root subtree)
VISITORS = {
    0x4DA1BA0: (0x110, 0x00, 0x5137E70, "slot 32 vtg +0x18 records"),
    0x4D9EAD0: (0x130, 0xF0, 0x513AB90, "slot 32 record +0xf0 map, 0xf0-byte key, 0x40-byte value"),
    0x4DA3220: (0x20, 0x20, 0x513BA50, "slot 32 record map value +0x00 set, 32-byte keys"),
    0x4DA1F60: (0x14, 0x14, 0x5138730, "slot 32 record map value +0x20 set, 20-byte keys"),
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
# Same arms in another register allocation (tag in rbx, word 0 in r15, count in
# rsi): not text-equal to the template, checked by emulation only.
VARIANTS = {0x4DA3220}
# Template-identical visitors reached under the 0xf0-byte key visitor 0x4719570,
# calling runner copy 0x41adc70 instead. Their fields are not mapped here.
OTHER_RUNNER = 0x41ADC70
OTHERS = {
    0x3C56810: (0x30, 0x18, 0x37C3FE0),
    0x3C5D4F0: (0x30, 0x18, 0x37C3FE0),
    0x3C5EB70: (0x38, 0x08, 0x37C96C0),
    0x3C5F2F0: (0x30, 0x18, 0x37C3FE0),
    0x3C61FF0: (0x48, 0x18, 0x37CC510),
    0x3C67A00: (0x30, 0x18, 0x37C3FE0),
}
# How the visitors added after review are reached. ("lea", at, descriptor): the
# instruction at `at` loads a descriptor whose visit word (+0x18) is the next
# function; ("call", at, target): a direct call or jump to the next function.
K_DESC, V_DESC = 0x649C858, 0x649C880
CHAINS = {
    0x4D9EAD0: [(0x4DA1BA0, "lea", 0x4DA1D52, 0x649CAD8), (0x534B990, "call", 0x534BA5A, 0x4D9EAD0)],
    0x4DA3220: [(0x4D9EAD0, "lea", 0x4D9EC82, V_DESC), (0x534B640, "call", 0x534B698, 0x4DA3220)],
    0x4DA1F60: [(0x4D9EAD0, "lea", 0x4D9EC82, V_DESC), (0x534B640, "call", 0x534B6D3, 0x4DA1F60)],
    0x3C56810: [(0x4D9EAD0, "lea", 0x4D9EC7B, K_DESC), (0x4719570, "lea", 0x471A807, 0x6494168),
                (0x451D140, "jump", None, 0x3C56810)],
    0x3C5D4F0: [(0x4D9EAD0, "lea", 0x4D9EC7B, K_DESC), (0x4719570, "lea", 0x4719606, 0x648F8D8),
                (None, "lea", 0x43D1186, 0x64882F0), (None, "lea", 0x442E0D1, 0x6488638),
                (0x43D5B30, "jump", None, 0x3C5D4F0)],
    0x3C5EB70: [(0x4D9EAD0, "lea", 0x4D9EC7B, K_DESC), (0x4719570, "lea", 0x471A991, 0x64940A0),
                (0x451D0D0, "jump", None, 0x3C5EB70)],
    0x3C5F2F0: [(0x4D9EAD0, "lea", 0x4D9EC7B, K_DESC), (0x4719570, "lea", 0x4719817, 0x6494190),
                (0x451D1A0, "jump", None, 0x3C5F2F0)],
    0x3C61FF0: [(0x4D9EAD0, "lea", 0x4D9EC7B, K_DESC), (0x4719570, "lea", 0x471A977, 0x6494078),
                (0x451D100, "jump", None, 0x3C61FF0)],
    0x3C67A00: [(0x4D9EAD0, "lea", 0x4D9EC7B, K_DESC), (0x4719570, "lea", 0x471A351, 0x6493D08),
                (0x451D0A0, "jump", None, 0x3C67A00)],
}
PROLOGUE = ["mov rdx, qword ptr [rdi + 0x18]", "movabs r15, 0x7ffffffffffffff8",
            "mov rbx, qword ptr [rdi]", "add r15, 8"]


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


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


def first(insns, pattern):
    ins = next(i for i in insns if re.fullmatch(pattern, text(i)))
    return f"{ins.address:#x} {text(ins)}"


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


def analyse(img, start, runner_target=RUNNER):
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
    runner = [i.address for i in insns if text(i) == f"call {runner_target:#x}"]
    return {
        "fde_end": f"{end:#x}", "sha256": digest, "instructions": len(insns),
        "dispatch_at": f"{insns[a].address:#x}", "state_register": reg, "stride": f"{stride:#x}",
        "loop_at": f"{insns[loop_at].address:#x}", "value_offset": f"{offset:#x}",
        "tree_iterator": f"{iterator:#x}", "runner_calls": [f"{x:#x}" for x in runner],
    }, dispatch, body


def build(img):
    visitors, templates, others = {}, {}, {}
    for table, runner, out in ((VISITORS, RUNNER, visitors), (OTHERS, OTHER_RUNNER, others)):
        for start in table:
            if start in VARIANTS:
                continue
            row, dispatch, loop = analyse(img, start, runner)
            out[f"{start:#x}"] = row
            for name, value in (("dispatch", dispatch), ("loop", loop)):
                templates.setdefault(name, value)
                assert templates[name] == value, (hex(start), name, value)
    variants = {}
    for start in VARIANTS:
        try:
            analyse(img, start)
        except (StopIteration, AssertionError, KeyError):
            pass
        else:
            raise AssertionError(f"{start:#x} unexpectedly matches the text template")
        end, digest, insns = img.decode(start)
        variants[f"{start:#x}"] = {
            "fde_end": f"{end:#x}", "sha256": digest, "instructions": len(insns),
            "runner_calls": [f"{i.address:#x}" for i in insns if text(i) == f"call {RUNNER:#x}"],
            "arm_selection": [first(insns, p) for p in (r"movabs rbx, 0x7ffffffffffffff8", r"mov r15, qword ptr \[rdi\]",
                                                          r"add rbx, 8", r"cmp r15, rbx", r"cmovae rcx, r15",
                                                          r"mov rcx, rsi", r"sub rcx, rdx", r"shl rax, 5")],
        }
    return {"target": {"path": "artifacts/node/115/hl-node", "sha256": SHA256},
            "capstone": capstone.__version__, "visitors": visitors, "variants": variants,
            "other_runner_visitors": others, "templates": templates,
            "chains": chains(img), "emulation": emulation(), "tree": tree_emulation(img),
            "controls": {**mutation_controls(), **tree_mutation_control(img)}}


def chains(img):
    """Re-derive every hop that reaches a visitor added after review."""
    xi = x86_115.load_image()
    rel = xi.relative()
    out = {}
    for target, hops in CHAINS.items():
        current, rows = None, []
        for function, kind, at, value in hops:
            function = current if function is None else function
            assert current in (None, function), (hex(target), hex(function), hex(current))
            assert xi.exact_fde(function), hex(function)
            _, _, insns = img.decode(function)
            if kind == "lea":
                ins = next(i for i in insns if i.address == at)
                assert ins.mnemonic == "lea" and "rip" in ins.op_str, (hex(at), text(ins))
                disp = int(ins.op_str.split("[rip ")[1].rstrip("]").replace(" ", ""), 0)
                assert ins.address + ins.size + disp == value, hex(at)
                current = rel[value + 0x18]
            else:
                hits = [i.address for i in insns if i.mnemonic in ("call", "jmp") and i.op_str == f"{value:#x}"]
                assert (at in hits) if at is not None else len(hits) == 1, (hex(function), hex(value), hits)
                current = value
            rows.append(f"{function:#x} {kind} {value:#x}" + (f" at {at:#x}" if at else "") +
                        (f" -> visit {current:#x}" if kind == "lea" else ""))
        assert current == target, (hex(target), hex(current))
        out[f"{target:#x}"] = rows
    return out


def emulation():
    """Run every visitor on its own bytes: ring layouts, descriptor lists and
    the tree-arm call. Strides and value offsets come from a full two-slot
    ring and must equal the tables above."""
    xi = x86_115.load_image()
    out = {}
    table = {**{k: (*v[:3], RUNNER) for k, v in VISITORS.items()}, **{k: (*v, OTHER_RUNNER) for k, v in OTHERS.items()}}
    for start, (stride, offset, iterator, runner) in table.items():
        emu = emulate.Emulator(xi, start, runner, iterator, False)
        probe = emu.run((2, emulate.BUFFER, 0, 2))
        (k0, kd), (k1, _) = probe["keys"]
        (v0, vd), _ = probe["values"]
        assert (k0, k1 - k0, v0 - k0) == (emulate.BUFFER, stride, offset), (hex(start), k1 - k0, v0 - k0)
        layouts = 0
        for cap, head, length in reference.cases(7):
            order, _ = emulate.ring_order(emu, stride, offset, cap, head, length)
            assert order == reference.native_indices(cap, head, length), (hex(start), cap, head, length, order)
            layouts += 1
        try:
            emu.run((emulate.TREE_TAG, emulate.NODES, 0, 1))
        except emulate.Stop as stop:
            assert str(stop) == "tree iterator called on a ring map", (hex(start), stop)
        else:
            raise AssertionError(f"{start:#x}: tree-tagged map did not reach the iterator")
        out[f"{start:#x}"] = {
            "runner": f"{runner:#x}", "stride": f"{stride:#x}", "value_offset": f"{offset:#x}",
            "tree_iterator": f"{iterator:#x}", "key_descriptor": f"{kd:#x}", "value_descriptor": f"{vd:#x}",
            "count_descriptor": f"{probe['extra'][0][1]:#x}", "ring_layouts_equal_to_replay": layouts,
        }
    return out


def mutation_controls():
    """The comparison is sensitive: inverting the head reduction (cmovae to
    cmovb) in a template visitor and in the variant breaks the replay."""
    xi = x86_115.load_image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = {}
    for start in (0x4DA1BA0, 0x4DA3220):
        stride, offset, iterator, _ = VISITORS[start]
        lo, hi = xi.exact_fde(start)
        off = xi.offset(start)
        ins = next(i for i in md.disasm(bytes(xi.blob[off:off + hi - lo]), start) if i.mnemonic == "cmovae")
        at = ins.address + bytes(ins.bytes).index(0x0F) + 1
        assert ins.bytes[at - ins.address] == 0x43
        emu = emulate.Emulator(xi, start, RUNNER, iterator, False, patches={at: 0x42})
        bad = sum(emulate.ring_order(emu, stride, offset, cap, head, length)[0] != reference.native_indices(cap, head, length)
                  for cap, head, length in reference.cases(7))
        assert bad > 0, hex(start)
        out[f"{start:#x} cmovae->cmovb at {ins.address:#x}"] = bad
    return out


# Tree shapes: an int is a leaf of that length, a list holds an internal
# node's children. Heights 0, 1 and 2, small and full nodes.
SHAPES = [1, 11, [5, 6], [2, 3, 1], [[5, 5], [6, 7, 8]], [[1, 2], [3, 4, 5]], [11] * 12]


def tree_counts(size):
    return list(range(size + 1)) if size <= 24 else sorted({0, 1, 2, 11, 12, 13, size - 1, size})


def tree_runs(emu, layout, fit):
    """Prefix counts must hand over the in-order (node, index) sequence; one
    entry more than the tree holds must reach the iterator's panic call."""
    runs = failures = 0
    for shape in SHAPES:
        tree = emulate.Tree(shape, layout)
        for count in tree_counts(tree.size):
            runs += 1
            try:
                ok = emulate.tree_pairs(emu, tree, count) == emulate.expected_pairs(fit, tree.order[:count])
            except (emulate.Stop, x86_115.Halt):
                ok = False
            failures += not ok
        try:
            emulate.tree_pairs(emu, tree, tree.size + 1)
            overrun = "no panic"
        except emulate.Stop as stop:
            overrun = str(stop)
        runs += 1
        failures += not overrun.startswith("iterator panic")
    return runs, failures


def tree_emulation(img):
    """Run every visitor's tree arm with its tree iterator executed on node
    images in the layout read from the iterator's own instructions."""
    xi = x86_115.load_image()
    out = {}
    table = {**{k: (v[2], RUNNER) for k, v in VISITORS.items()}, **{k: (v[2], OTHER_RUNNER) for k, v in OTHERS.items()}}
    for start, (iterator, runner) in table.items():
        layout = emulate.iterator_layout(xi, iterator)
        emu = emulate.Emulator(xi, start, runner, iterator, True)
        fit = emulate.slot_map(emu, layout)
        runs, failures = tree_runs(emu, layout, fit)
        assert failures == 0, (hex(start), failures)
        empty = emulate.Tree(3, layout)
        assert emulate.tree_pairs(emu, empty, 3, root=0) == [], hex(start)  # null root: nothing, whatever the count
        out[f"{start:#x}"] = {"tree_iterator": f"{iterator:#x}", "layout": {k: v if k == "instructions" else f"{v:#x}" for k, v in layout.items()},
                              "slots": {k: f"{v:#x}" for k, v in fit.items()}, "in_order_runs": runs}
    # The fit for 0x51362c0 equals the address arithmetic of its return block.
    _, _, insns = img.decode(0x51362C0)
    assert [text(i) for i in insns if 0x5136481 <= i.address <= 0x513648D] == [
        "lea rax, [rdx + rcx*8]", "add rax, 8", "lea rcx, [rcx + rcx*8]", "lea rdx, [rdx + rcx*8 + 0x60]"]
    assert out["0x4da0520"]["slots"] == {"key_offset": "0x8", "key_size": "0x8", "value_offset": "0x60", "value_size": "0x48"}
    return out


def tree_mutation_control(img):
    """Advancing two entries per leaf step (`lea rsi, [rcx + 1]` patched to
    `+ 2` in 0x51362c0) must break the in-order check."""
    _, _, insns = img.decode(0x51362C0)
    ins = next(i for i in insns if text(i) == "lea rsi, [rcx + 1]")
    assert ins.bytes[-1] == 1
    xi = x86_115.load_image()
    at = ins.address + ins.size - 1
    layout = emulate.iterator_layout(xi, 0x51362C0)
    clean = emulate.Emulator(xi, 0x4DA0520, RUNNER, 0x51362C0, True)
    fit = emulate.slot_map(clean, layout)
    emu = emulate.Emulator(xi, 0x4DA0520, RUNNER, 0x51362C0, True, patches={at: 2})
    runs, failures = tree_runs(emu, layout, fit)
    assert failures > 0
    return {f"0x51362c0 lea rsi, [rcx + 1] -> + 2 at {ins.address:#x}": failures}


def check(records):
    for start, (stride, offset, iterator, _) in VISITORS.items():
        row = records["emulation"][f"{start:#x}"]
        assert (int(row["stride"], 16), int(row["value_offset"], 16), int(row["tree_iterator"], 16)) == \
            (stride, offset, iterator), (hex(start), row)
        if start not in VARIANTS:
            row = records["visitors"][f"{start:#x}"]
            assert (int(row["stride"], 16), int(row["value_offset"], 16), int(row["tree_iterator"], 16)) == \
                (stride, offset, iterator), (hex(start), row)
        else:
            row = records["variants"][f"{start:#x}"]
        assert len(row["runner_calls"]) == 1, hex(start)
    for start, (stride, offset, iterator) in OTHERS.items():
        row = records["other_runner_visitors"][f"{start:#x}"]
        assert (int(row["stride"], 16), int(row["value_offset"], 16), int(row["tree_iterator"], 16)) == \
            (stride, offset, iterator) and len(row["runner_calls"]) == 1, (hex(start), row)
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
    assert json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_213_2104) == records, "records.json differs"
    assert (HERE / "oracle.tsv").read_text() == oracle, "oracle.tsv differs"
    accepted, rejected = check(records)
    emulated = records["emulation"]
    print(f"PASS: node #115 SHA-256 {SHA256}")
    print(f"PASS: {len(records['visitors'])} tracker and {len(records['other_runner_visitors'])} other-runner map "
          f"visitors share one dispatch template ({len(records['templates']['dispatch'])} tokens) and one loop "
          f"template ({len(records['templates']['loop'])} tokens); {len(VARIANTS)} register variant "
          f"{', '.join(records['variants'])} does not; vector visitor 0x5ab9e60 rejected")
    print(f"PASS: {len(records['chains'])} reachability chains re-derived for the visitors added after review")
    print(f"PASS: {len(emulated)} visitors emulated on their own bytes: strides, value offsets, descriptors and "
          f"tree-iterator calls bound; all hand over the replayed slots on {len(list(reference.cases(7)))} "
          f"layouts each ({sum(r['ring_layouts_equal_to_replay'] for r in emulated.values())} runs); mutation controls "
          + ", ".join(f"{k}: {v} mismatches" for k, v in records["controls"].items()))
    trees = records["tree"]
    print(f"PASS: tree arm of {len(trees)} visitors run with their {len({r['tree_iterator'] for r in trees.values()})} "
          f"tree iterators on node images in the iterator's layout: {sum(r['in_order_runs'] for r in trees.values())} runs "
          f"hand over the in-order (node, index) sequence or panic one entry past the end; a null root hands over nothing")
    print(f"PASS: ring replay agrees with the host model on {accepted} accepted layouts; {rejected} rejected layouts "
          f"leave the backing or repeat a slot; {oracle.count(chr(10))} oracle lines reproduced")


if __name__ == "__main__":
    main()
