#!/usr/bin/env python3
"""Re-derive the #115 tokio_spawn_forever service census from the pinned ELF.

Every claim in README.md is checked against artifacts/node/115/hl-node: the closed set of routes into the
handoff 0x15d6730, the two GOT-slot wrappers and the launch-Once closure, and the name each route passes.
The binary is only read. Five corruption controls re-run the same checks on mutated copies and must fail.

    python3 research/work-items/RE-012-i3927-forever-service-census/verify.py [--write]
"""

import bisect
import json
import pathlib
import re
import struct
import sys

import capstone
import numpy as np
from capstone import x86

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import Image, load_image  # noqa: E402

HANDOFF = 0x15D6730           # tokio_spawn_forever handoff (RE-012-worker-completion-115 `tokio_spawn`)
STRUCT_WRAPPER = 0x15D6310    # name/len/task/vtable/flag read from one struct, then the handoff
OPTIONAL_WRAPPER = 0x15D6EF0  # Option<&str> name: Some -> handoff, None -> plain spawn 0x15ca9e0
ONCE_CLOSURE = 0x15D2FB0      # launch-Once body (vtable 0x6401200), two named observers
FORMAT = 0x64DF6E8            # alloc::fmt::format slot

# Direct `call 0x15d6730` sites. Each value is the route class.
DIRECT = {
    0x15D308B: "once", 0x15D314B: "once", 0x15D6287: "forward", 0x15D6340: "struct-wrapper",
    0x15D6F1B: "optional-wrapper", 0x2A90F57: "forward", 0x2A91037: "forward", 0x2A91117: "forward",
    0x2A911F7: "forward", 0x2AD54C4: "format", 0x2AD583F: "format", 0x2AF26A2: "future-field",
    0x2AF2F68: "literal", 0x4780A1B: "literal", 0x4783434: "literal", 0x4FAF847: "literal",
    0x5A625A2: "literal", 0x5A6264E: "literal", 0x5A6D11E: "literal", 0x5A79410: "literal",
    0x5A7B227: "literal", 0x5A7CF8C: "literal", 0x5A7D062: "literal", 0x5A7E471: "literal",
}
LITERAL = {
    0x2AF2F68: "consensus state", 0x4780A1B: "traffic_logger", 0x4783434: "lz4_stats",
    0x4FAF847: "consensus rpc store", 0x5A625A2: "gossip rpc status", 0x5A6264E: "gossip rpc request handler",
    0x5A6D11E: "node_disabler", 0x5A79410: "override fraction updater", 0x5A7B227: "consensus out_recver",
    0x5A7CF8C: "external_tx_recver", 0x5A7D062: "external_tx_forwarder", 0x5A7E471: "node_ip_updater",
}
# Forwarding wrappers: handoff site -> (wrapper FDE, its only direct caller, name at that caller).
FORWARD = {
    0x15D6287: (0x15D6230, 0x1534F75, "monitor disk and api_secrets"),
    0x2A90F57: (0x2A90F00, 0x2CB92D4, "update outcome meta cache"),
    0x2A91117: (0x2A910C0, 0x2CBE5B4, "consensus state"),
    0x2A911F7: (0x2A911A0, 0x2CB9751, "node_evm_request_handler"),
    0x2A91037: (0x2A90FE0, 0x2CBDD32, None),  # name from the startup future, see FUTURE_FIELD
}
SLOTS = {0x64E1748: STRUCT_WRAPPER, 0x64E1758: OPTIONAL_WRAPPER, 0x6401220: ONCE_CLOSURE}
SLOT_READERS = {
    0x2AEDD45: (0x64E1748, "call"), 0x2AEE220: (0x64E1748, "call"), 0x2E06CBA: (0x64E1758, "call"),
    0x2E0703A: (0x64E1758, "call"), 0x5A7CC6C: (0x64E1758, "call"), 0x5A81FA5: (0x64E1758, "call"),
    0x5A82036: (0x64E1758, "jmp"),
}

# Instruction witnesses: (va, exact capstone text). Names and templates are checked from the bytes below.
WITNESS = {
    "struct-wrapper 0x15d6310": [
        (0x15D631F, "mov rdi, qword ptr [rdi]"), (0x15D6322, "mov rsi, qword ptr [rax + 8]"),
        (0x15D632A, "mov r8, qword ptr [rax + 0x18]"), (0x15D632E, "movzx ebp, byte ptr [rax + 0x20]"),
        (0x15D633C, "movzx edx, bpl"), (0x15D6340, "call 0x15d6730")],
    "optional-wrapper 0x15d6ef0": [
        (0x15D6F01, "test rdi, rdi"), (0x15D6F04, "je 0x15d6f22"), (0x15D6F10, "mov edx, 1"),
        (0x15D6F1B, "call 0x15d6730"), (0x15D6F2F, "call 0x15ca9e0")],
    "gossip connection listener 0x2ad5280": [
        (0x2AD52A0, "mov byte ptr [rsp + 6], 1"), (0x2AD5327, "lea rax, [rsp + 6]"),
        (0x2AD5331, "mov rax, qword ptr [rip + 0x3a11fd8]"), (0x2AD533D, "lea rsi, [rip - 0x2688a19]"),
        (0x2AD5351, "call qword ptr [rip + 0x3a0a391]"), (0x2AD5364, "mov rax, qword ptr [rsp + 0x88]"),
        (0x2AD536C, "mov qword ptr [rsp + 8], rax"), (0x2AD5371, "mov rax, qword ptr [rsp + 0x90]"),
        (0x2AD5379, "mov qword ptr [rsp + 0x38], rax"), (0x2AD54A6, "mov r15, qword ptr [rsp + 8]"),
        (0x2AD54B4, "mov rdi, r15"), (0x2AD54B7, "mov rsi, qword ptr [rsp + 0x38]"), (0x2AD54BC, "mov edx, 1")],
    "validator connection listener 0x2ad5600": [
        (0x2AD5620, "mov byte ptr [rsp + 6], 0"), (0x2AD56BD, "lea rsi, [rip - 0x2688d99]"),
        (0x2AD56B1, "mov rax, qword ptr [rip + 0x3a11c58]"), (0x2AD56D1, "call qword ptr [rip + 0x3a0a011]"),
        (0x2AD582F, "mov rdi, r15"), (0x2AD5832, "mov rsi, qword ptr [rsp + 0x30]"), (0x2AD5837, "mov edx, 1")],
    "role Display 0x5b56320": [
        (0x5B56323, "cmp byte ptr [rdi], 1"), (0x5B56326, "jne 0x5b5633d"),
        (0x5B56328, "lea rsi, [rip - 0x52175dc]"), (0x5B5632F, "mov edx, 6"),
        (0x5B5633D, "lea rsi, [rip - 0x521769c]"), (0x5B56344, "mov edx, 9")],
    "listener name in 0x2cbbbe0": [
        (0x2CBD7E8, "mov rax, qword ptr [rip + 0x3829ca1]"), (0x2CBD7F7, "lea rsi, [rip - 0x287686c]"),
        (0x2CBD811, "call qword ptr [rip + 0x3821ed1]"), (0x2CBD81F, "mov qword ptr [rbx + 0x1038], rax"),
        (0x2CBD82F, "movdqu xmmword ptr [rbx + 0x1028], xmm0"), (0x2CBDBA5, "mov rdi, qword ptr [rbx + 0x1030]"),
        (0x2CBDBAC, "mov rsi, qword ptr [rbx + 0x1038]"), (0x2CBDD32, "call 0x2a90fe0")],
    "listener name in 0x2af0660": [
        (0x2AF2115, "mov rax, qword ptr [rip + 0x39f5374]"), (0x2AF2124, "lea rsi, [rip - 0x26ab199]"),
        (0x2AF213E, "call qword ptr [rip + 0x39ed5a4]"), (0x2AF214C, "mov qword ptr [rbx + 0x1038], rax"),
        (0x2AF215C, "movdqu xmmword ptr [rbx + 0x1028], xmm0"), (0x2AF24CD, "mov r15, qword ptr [rbx + 0x1030]"),
        (0x2AF24D4, "mov r12, qword ptr [rbx + 0x1038]"), (0x2AF2694, "mov rdi, r15"),
        (0x2AF2697, "mov rsi, r12"), (0x2AF269A, "mov edx, 1"), (0x2AF26A2, "call 0x15d6730")],
    "struct sites in 0x2aeaef0": [
        (0x2AEDD03, "lea rax, [rip - 0x24e8df0]"), (0x2AEDD0A, "mov qword ptr [rsp + 0x3210], rax"),
        (0x2AEDD12, "mov qword ptr [rsp + 0x3218], 0x19"), (0x2AEDD35, "mov byte ptr [rsp + 0x3230], 1"),
        (0x2AEDD3D, "lea rdi, [rsp + 0x3210]"),
        (0x2AEE1DE, "lea rax, [rip - 0x24e86df]"), (0x2AEE1E5, "mov qword ptr [rsp + 0x1f50], rax"),
        (0x2AEE1ED, "mov qword ptr [rsp + 0x1f58], 0x18"), (0x2AEE210, "mov byte ptr [rsp + 0x1f70], 1"),
        (0x2AEE218, "lea rdi, [rsp + 0x1f50]")],
    "optional sites in 0x5a81ed0": [
        (0x5A81F51, "lea rcx, [rip - 0x51465f5]"), (0x5A81F58, "xor edi, edi"), (0x5A81F5A, "test bpl, bpl"),
        (0x5A81F5D, "cmovne rdi, rcx"), (0x5A81F9D, "mov esi, 0x1f"),
        (0x5A81FF1, "lea rax, [rip - 0x5146676]"), (0x5A81FF8, "xor r14d, r14d"), (0x5A81FFB, "test bpl, bpl"),
        (0x5A81FFE, "cmovne r14, rax"), (0x5A8201C, "mov esi, 0x1f"), (0x5A82021, "mov rdi, r14")],
    "launch-Once closure 0x15d2fb0": [
        (0x15D2FD3, "lea rax, [rip - 0x1178fb6]"), (0x15D2FDF, "mov qword ptr [rsp + 0x28], 4"),
        (0x15D2FE8, "lea rax, [rip + 0x4e2e4a9]"), (0x15D300F, "lea rsi, [rip - 0x11996c1]"),
        (0x15D3020, "call qword ptr [rip + 0x4f0c6c2]"), (0x15D302B, "mov r14, qword ptr [rsp + 0x10]"),
        (0x15D3030, "mov r15, qword ptr [rsp + 0x18]"), (0x15D307D, "mov rdi, r14"), (0x15D3080, "mov rsi, r15"),
        (0x15D30A3, "lea rax, [rip - 0x1178f36]"), (0x15D30AF, "mov qword ptr [rsp + 0x28], 4"),
        (0x15D30B8, "lea rax, [rip + 0x4e2e3d9]"), (0x15D30D3, "lea rsi, [rip - 0x1199785]"),
        (0x15D30E4, "call qword ptr [rip + 0x4f0c5fe]"), (0x15D313D, "mov rdi, r14"), (0x15D3140, "mov rsi, r15")],
}
# Byte strings the witnesses point at: (va, bytes).
STRINGS = [
    (0x44C92B, b"\xc0\x14 connection listener\x00"), (0x93ED53, b"gossip"), (0x93ECA8, b"validator"),
    (0x446F92, b"2listening for incoming connections home_validator=\xc0\x00"),
    (0x604F1A, b"update outcome meta cache"), (0x605B06, b"node_evm_request_handler"),
    (0x93B963, b"nv_stream_apply_execution_state"), (0x93B982, b"nv_stream_forward_client_blocks"),
    (0x439955, b"\xc0\x01_\xc0\x00"), (0x469C28, b"tokio_scheduled_observer"), (0x45A024, b"fast"),
    (0x45A174, b"slow"),
]
RELATIVE = {0x64E7310: 0x5B56320, 0x64E7490: 0x581F7A0, 0x6401498: 0x469C28, FORMAT: None}
STATIC_WORDS = [(0x64014A0, 0x18)]  # length word of the &str at 0x6401498


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Census:
    def __init__(self, image):
        self.im = image
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        text = image.named[".text"]
        self.base, self.off, self.size = text["address"], text["offset"], text["size"]
        self.data = image.blob[self.off:self.off + self.size]
        self.errors = []
        self._fde_cache = {}

    def fde(self, va):
        k = bisect.bisect_right(self.im.starts, va) - 1
        if k < 0:
            return None
        s = self.im.starts[k]
        e = self.im.fde_ends[s]
        return (s, e) if s <= va < e else None

    def insns(self, start):
        if start not in self._fde_cache:
            s, e = start, self.im.fde_ends[start]
            o = self.im.offset(s)
            self._fde_cache[start] = list(self.md.disasm(self.im.blob[o:o + (e - s)], s))
        return self._fde_cache[start]

    def at(self, va):
        f = self.fde(va)
        if f is None:
            return None
        for x in self.insns(f[0]):
            if x.address == va:
                return x
        return None

    def text(self, va):
        x = self.at(va)
        return None if x is None else ("%s %s" % (x.mnemonic, x.op_str)).strip()

    def fail(self, msg):
        self.errors.append(msg)

    def bytes_at(self, va, n):
        o = self.im.offset(va)
        return self.im.blob[o:o + n]

    def _rel32_hits(self, want, width):
        """Offsets i where base + i + width + int32(data[i:i+4]) == want (vectorised over .text)."""
        hits = []
        n = len(self.data)
        for a in range(4):
            count = (n - a) // 4
            vals = np.frombuffer(self.data, dtype="<i4", count=count, offset=a).astype(np.int64)
            idx = a + 4 * np.arange(count, dtype=np.int64)
            hits.extend(int(i) for i in idx[vals == (want - self.base - width) - idx])
        return sorted(hits)

    def direct_refs(self, target, opcodes=b"\xe8"):
        found = []
        for i in self._rel32_hits(target, 4):
            if i == 0 or self.data[i - 1] not in opcodes:
                continue
            x = self.at(self.base + i - 1)
            if x is not None and x.size == 5:
                found.append((x.address, x.mnemonic))
        return found

    def rip_refs(self, slot):
        found = []
        for i in self._rel32_hits(slot, 4):
            for back in (2, 3):
                x = self.at(self.base + i - back)
                if x is not None and x.size == back + 4:
                    found.append((x.address, x.mnemonic))
        return found

    def writes(self, x, names):
        regs = {x.reg_name(r) for r in x.regs_access()[1]}
        return bool(regs & set(names))

    def jump_targets(self, start):
        out = {}
        for x in self.insns(start):
            if x.mnemonic.startswith("j") and x.operands and x.operands[0].type == x86.X86_OP_IMM:
                out.setdefault(x.operands[0].imm, []).append(x.address)
        return out

    def straight(self, start, end, regs, allow_calls=False):
        """Every backward path from `end` reaches the instruction at `start` without writing regs (and
        without a call unless the regs are callee-saved). Predecessors are fall-through and direct jumps
        of the same FDE; targets of indirect jumps are not followed (see README limits)."""
        f = self.fde(start)
        body = self.insns(f[0])
        targets = self.jump_targets(f[0])
        pos = {x.address: k for k, x in enumerate(body)}
        bad = []
        seen = set()
        work = [pos[end]]
        while work:
            k = work.pop()
            preds = []
            if k > 0 and body[k - 1].mnemonic not in ("jmp", "ret", "ud2"):
                preds.append(k - 1)
            preds.extend(pos[s] for s in targets.get(body[k].address, []))
            if k == 0:
                bad.append("path from %#x reaches the FDE entry" % end)
            for p in preds:
                if p in seen:
                    continue
                seen.add(p)
                x = body[p]
                if x.address == start:
                    continue
                if (x.mnemonic.startswith("call") and not allow_calls) or self.writes(x, regs):
                    bad.append("%#x %s %s" % (x.address, x.mnemonic, x.op_str))
                    continue
                work.append(p)
        return bad

    def last_writer(self, site, names, limit=30):
        f = self.fde(site)
        body = self.insns(f[0])
        idx = [i for i, x in enumerate(body) if x.address == site][0]
        for x in reversed(body[max(0, idx - limit):idx]):
            if x.mnemonic.startswith("call"):
                return None
            if self.writes(x, names):
                return x
        return None

    def literal(self, site):
        """rdi = lea rip, esi = imm, edx = 1 in straight-line code before `site`."""
        f = self.fde(site)
        body = self.insns(f[0])
        idx = [i for i, x in enumerate(body) if x.address == site][0]
        got = {}
        for x in reversed(body[max(0, idx - 30):idx]):
            if x.mnemonic.startswith("call"):
                break
            for key, names in (("rdi", ("rdi", "edi")), ("rsi", ("rsi", "esi")), ("rdx", ("rdx", "edx"))):
                if key not in got and self.writes(x, names):
                    got[key] = x
        rdi, rsi = got.get("rdi"), got.get("rsi")
        if not (rdi and rsi and rdi.mnemonic == "lea" and rdi.operands[1].mem.base == x86.X86_REG_RIP
                and rsi.mnemonic == "mov" and rsi.operands[1].type == x86.X86_OP_IMM):
            return None
        for w in (rdi, rsi):
            bad = self.straight(w.address, site, ("rdi", "edi") if w is rdi else ("rsi", "esi"))
            if bad:
                self.fail("literal argument at %#x clobbered: %s" % (site, bad))
                return None
        addr = rdi.address + rdi.size + rdi.operands[1].mem.disp
        n = rsi.operands[1].imm
        flag = got.get("rdx")
        flag_v = flag.operands[1].imm if flag is not None and flag.operands[1].type == x86.X86_OP_IMM else None
        return {"name_va": addr, "len": n, "name": self.bytes_at(addr, n).decode("utf-8", "replace"),
                "rdi_insn": rdi.address, "rsi_insn": rsi.address, "flag": flag_v}

    def forwarded(self, wrapper, site):
        """The wrapper copies rdi/rsi into callee-saved registers in its prologue, never writes them again,
        and moves them back into rdi/rsi right before the handoff."""
        body = self.insns(wrapper)
        moves = {}
        for x in body:
            if x.address >= site or x.mnemonic.startswith("call"):
                break
            if x.mnemonic == "mov" and len(x.operands) == 2 and x.operands[1].type == x86.X86_OP_REG:
                src = x.reg_name(x.operands[1].reg)
                if src in ("rdi", "rsi") and src not in moves:
                    moves[src] = (x.reg_name(x.operands[0].reg), x.address)
        out = {}
        for arg in ("rdi", "rsi"):
            if arg not in moves:
                return None
            reg, va = moves[arg]
            if self.straight(va, site, (reg,), allow_calls=True):
                return None
            last = self.last_writer(site, (arg, "e" + arg[1:]))
            if last is None or "%s %s" % (last.mnemonic, last.op_str) != "mov %s, %s" % (arg, reg):
                return None
            out[arg] = [reg, hex(va), hex(last.address)]
        return out

def check(image, write=False):
    c = Census(image)
    rec = {"handoff": hex(HANDOFF), "direct": [], "slots": [], "slot_readers": [], "witness": {}}

    # 1. Closed set of direct handoff calls; no jump or RELATIVE reference to the handoff.
    sites = c.direct_refs(HANDOFF, b"\xe8\xe9")
    got = {va for va, m in sites if m == "call"}
    if any(m != "call" for _, m in sites):
        c.fail("non-call reference to the handoff: %s" % [hex(v) for v, m in sites if m != "call"])
    if got != set(DIRECT):
        c.fail("handoff call sites differ: missing %s extra %s" % (
            sorted(hex(v) for v in set(DIRECT) - got), sorted(hex(v) for v in got - set(DIRECT))))
    rel = image.relative()
    if any(t == HANDOFF for t in rel.values()):
        c.fail("the handoff has a RELATIVE reference")

    # 2. Literal names at the handoff.
    for va in sorted(DIRECT):
        row = {"site": hex(va), "fde": hex(c.fde(va)[0]) if c.fde(va) else None, "route": DIRECT[va]}
        if DIRECT[va] == "literal":
            lit = c.literal(va)
            if lit is None or lit["name"] != LITERAL[va] or lit["flag"] != 1:
                c.fail("literal at %#x: %r" % (va, lit and (lit["name"], lit["flag"])))
            else:
                row.update(name=lit["name"], name_va=hex(lit["name_va"]), flag=lit["flag"])
        rec["direct"].append(row)

    # 3. Forwarding wrappers and their single callers.
    for site, (wrapper, caller, name) in sorted(FORWARD.items()):
        fw = c.forwarded(wrapper, site)
        if fw is None:
            c.fail("wrapper %#x does not forward rdi/rsi to %#x" % (wrapper, site))
        callers = c.direct_refs(wrapper)
        if [v for v, _ in callers] != [caller]:
            c.fail("wrapper %#x callers %s" % (wrapper, [hex(v) for v, _ in callers]))
        row = next(r for r in rec["direct"] if r["site"] == hex(site))
        row.update(wrapper=hex(wrapper), caller=hex(caller), forwarded=fw)
        if name is not None:
            lit = c.literal(caller)
            if lit is None or lit["name"] != name:
                c.fail("forwarded name at %#x: %r" % (caller, lit and lit["name"]))
            else:
                row.update(name=name, name_va=hex(lit["name_va"]))
        else:
            row.update(name="listening for incoming connections home_validator={}")

    # 3b. Callers of the two in-place listener formatters (twin startup futures 0x2aeaef0 / 0x2cb6500).
    for fn, want in ((0x2AD5280, [0x2AED23E, 0x2CB885E]), (0x2AD5600, [0x2AECF5D, 0x2CB857D])):
        have = [v for v, m in c.direct_refs(fn, b"\xe8\xe9")]
        if have != want:
            c.fail("callers of %#x: %s" % (fn, [hex(v) for v in have]))
        rec.setdefault("listener_callers", {})[hex(fn)] = [hex(v) for v in have]

    # 4. Slot-dispatched wrappers and the Once closure.
    for slot, target in sorted(SLOTS.items()):
        if rel.get(slot) != target:
            c.fail("slot %#x -> %s, expected %#x" % (slot, rel.get(slot) and hex(rel.get(slot)), target))
        rec["slots"].append({"slot": hex(slot), "target": hex(target)})
    for target in (STRUCT_WRAPPER, OPTIONAL_WRAPPER, ONCE_CLOSURE):
        if c.direct_refs(target, b"\xe8\xe9") and target != ONCE_CLOSURE:
            c.fail("direct reference to slot-only wrapper %#x" % target)
        extra = [hex(s) for s, t in rel.items() if t == target and s not in SLOTS]
        if extra:
            c.fail("other RELATIVE slots for %#x: %s" % (target, extra))
    once_callers = [v for v, _ in c.direct_refs(ONCE_CLOSURE)]
    if once_callers != [0x15D869B]:
        c.fail("Once closure direct callers %s" % [hex(v) for v in once_callers])
    readers = {}
    for slot in (0x64E1748, 0x64E1758):
        for va, m in c.rip_refs(slot):
            readers[va] = (slot, m)
    if readers != SLOT_READERS:
        c.fail("slot readers differ: %s" % {hex(k): (hex(v[0]), v[1]) for k, v in readers.items()})
    rec["slot_readers"] = [{"site": hex(k), "slot": hex(v[0]), "kind": v[1], "fde": hex(c.fde(k)[0])}
                           for k, v in sorted(readers.items())]

    # 5. Instruction witnesses, strings and data words.
    for group, rows in WITNESS.items():
        out = []
        for va, want in rows:
            have = c.text(va)
            if have != want:
                c.fail("%s %#x: %r != %r" % (group, va, have, want))
            out.append([hex(va), have])
        rec["witness"][group] = out
    for va, want in STRINGS:
        if c.bytes_at(va, len(want)) != want:
            c.fail("string at %#x" % va)
    for slot, target in RELATIVE.items():
        if target is not None and rel.get(slot) != target:
            c.fail("RELATIVE %#x" % slot)
    for va, want in STATIC_WORDS:
        if struct.unpack("<Q", c.bytes_at(va, 8))[0] != want:
            c.fail("word at %#x" % va)
    # Register-carried names reach the handoff unchanged (callee-saved registers survive calls).
    paths = {}
    for start, end, regs, calls in ((0x2AF24D4, 0x2AF26A2, ("r15", "r12"), True),
                                    (0x2CBDBAC, 0x2CBDD32, ("rdi", "rsi"), False),
                                    (0x5A81F5D, 0x5A81FA5, ("rdi",), False),
                                    (0x5A81FFE, 0x5A82021, ("r14",), True),
                                    (0x5A82021, 0x5A82036, ("rdi",), False),
                                    (0x2AD54A6, 0x2AD54C4, ("r15",), True)):
        bad = c.straight(start, end, regs, allow_calls=calls)
        paths["%#x..%#x" % (start, end)] = bad
        if bad:
            c.fail("register path %#x..%#x: %s" % (start, end, bad))
    rec["register_paths"] = paths
    if write:
        (HERE / "records.json").write_text(json.dumps(rec, indent=1) + "\n")
    return c.errors, rec


def mutate(blob, va, new, image):
    b = bytearray(blob)
    o = image.offset(va)
    b[o:o + len(new)] = new
    return Image(bytes(b))


def main():
    write = "--write" in sys.argv
    image = load_image()
    errors, rec = check(image, write)
    if errors:
        for e in errors:
            print("FAIL", e)
        sys.exit(1)
    stored = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_217_2304)
    if stored != json.loads(json.dumps(rec)):
        print("FAIL records.json differs from the re-derived census")
        sys.exit(1)
    named = [r for r in rec["direct"] if r.get("name")]
    print("handoff sites %d, named %d, slot readers %d, witness groups %d" % (
        len(rec["direct"]), len(named), len(rec["slot_readers"]), len(rec["witness"])))
    blob = image.blob
    rewrite = image.offset(0x5A6D11E)
    rel32 = struct.unpack_from("<i", blob, rewrite + 1)[0]
    controls = {
        "name byte (node_disabler -> node_disablex)": mutate(blob, 0x93B0A9 + 12, b"x", image),
        "literal length (traffic_logger 0xe -> 0xd)": mutate(blob, 0x4780A0E + 1, b"\x0d", image),
        "handoff call retargeted (0x5a6d11e)": mutate(blob, 0x5A6D11E + 1, struct.pack("<i", rel32 + 0x10), image),
        "role byte (gossip listener 1 -> 0)": mutate(blob, 0x2AD52A0 + 4, b"\x00", image),
        "observer suffix (fast -> fist)": mutate(blob, 0x45A025, b"i", image),
    }
    for label, img in controls.items():
        errs, _ = check(img)
        print("control %-45s %s (%d findings)" % (label, "rejected" if errs else "ACCEPTED", len(errs)))
        if not errs:
            sys.exit(1)
    print("OK")


if __name__ == "__main__":
    main()
