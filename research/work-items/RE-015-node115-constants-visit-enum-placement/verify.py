"""RE-015 / #3909: place both operands of the AwsName MessagePack visit_enum at 0x14be160.

Input is the compiler output already committed by RE-001-node115-serde-w3-residual-visitors:
1,223 unlinked bytes, one PLT32 call and one PC32 reference to a 79-entry jump table. Each
destination is chosen without reading the fields of 0x14be160:

  jump table  the only aligned .rodata position whose 79 cells equal the compiler's entries;
  call        of the any_inner copies equal to the registered one, the copy called by the other
              function that dispatches on 79 variants through calls to one unit_variant.

The linked body must then equal the node without masks. The node is read, never executed.
  verify.py          recheck records.json and linked.bin
  verify.py --write  store them
"""
from __future__ import annotations

import argparse, bisect, hashlib, json, struct, sys
from collections import Counter
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/fde_extents.py").exists())
sys.path.insert(0, str(ROOT / "tools"))
import elf_index  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

def _strict_object_pairs_269_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = ROOT / "research/work-items/RE-001-node115-serde-w3-residual-visitors"
START, END, VARIANTS = 0x14BE160, 0x14BE627, 79


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class Node:
    def __init__(self):
        self.raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        assert sha(self.raw) == NODE_SHA, "node #115 digest mismatch"
        secs = {s["name"]: s for s in elf_index.sections(self.raw)}
        self.text, self.ro = secs[".text"], secs[".rodata"]
        self.fdes = {r["start"]: r["end"] for r in fde_extents(self.raw)[1] if r["section"] == ".text"}
        self.starts = sorted(self.fdes)
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True

    def code(self, start: int) -> bytes:
        o = self.text["offset"] + start - self.text["address"]
        return self.raw[o:o + self.fdes[start] - start]

    def owner(self, va: int) -> int:
        return self.starts[bisect.bisect_right(self.starts, va) - 1]

    def masked(self, start: int) -> bytes:
        """Body with every RIP displacement and every branch leaving the function zeroed."""
        body = bytearray(self.code(start))
        for i in self.md.disasm(bytes(body), start):
            at = i.address - start
            if i.disp_size == 4 and "rip" in i.op_str:
                body[at + i.disp_offset:at + i.disp_offset + 4] = bytes(4)
            elif i.imm_size == 4 and (i.mnemonic == "call" or i.mnemonic[0] == "j"):
                if not start <= i.operands[0].imm < self.fdes[start]:
                    body[at + i.imm_offset:at + i.imm_offset + 4] = bytes(4)
        return bytes(body)

    def callers(self, targets: set) -> dict:
        """Direct calls in .text, confirmed by decoding the calling function. The window is skipped."""
        t, out = self.text, {x: set() for x in targets}
        data = self.raw[t["offset"]:t["offset"] + t["size"]]
        p = data.find(b"\xe8")
        while 0 <= p < len(data) - 4:
            dst = t["address"] + p + 5 + struct.unpack_from("<i", data, p + 1)[0]
            if dst in out:
                site = t["address"] + p
                fn = self.owner(site)
                if fn != START and any(i.address == site and i.mnemonic == "call"
                                       for i in self.md.disasm(self.code(fn), fn)):
                    out[dst].add(fn)
            p = data.find(b"\xe8", p + 1)
        return out


def find_table(node: Node, entries: list) -> int:
    ro = node.raw[node.ro["offset"]:node.ro["offset"] + node.ro["size"]]
    first, delta, hits = START + entries[0], entries[1] - entries[0], []
    for off in range(0, len(ro) - 4 * len(entries) + 1, 4):
        va = node.ro["address"] + off
        a, b = struct.unpack_from("<ii", ro, off)
        if a == first - va and b - a == delta:
            cells = struct.unpack_from("<%di" % len(entries), ro, off)
            if all(c == START + e - va for c, e in zip(cells, entries)):
                hits.append(va)
    assert len(hits) == 1, ("jump table is not unique", hits)
    return hits[0]


def dispatch_calls(node: Node, fn: int) -> int:
    """Largest number of calls from fn to one direct destination."""
    n = Counter(i.operands[0].imm for i in node.md.disasm(node.code(fn), fn)
                if i.mnemonic == "call" and i.operands[0].type == capstone.x86.X86_OP_IMM)
    return max(n.values(), default=0)


def find_callee(node: Node, registered: int) -> dict:
    size, want = node.fdes[registered] - registered, node.masked(registered)
    copies = [a for a in node.starts if node.fdes[a] - a == size and node.masked(a) == want]
    callers = node.callers(set(copies))
    chosen = {c: sorted(f for f in fs if dispatch_calls(node, f) == VARIANTS) for c, fs in callers.items()}
    chosen = {c: fs for c, fs in chosen.items() if fs}
    assert len(chosen) == 1, ("witness is not unique", chosen)
    (callee, witness), = chosen.items()
    return dict(callee=callee, witness=witness, copies=copies)


def link(body: bytes, places: list) -> bytes:
    out = bytearray(body)
    for p in places:
        struct.pack_into("<i", out, p["offset"], p["target"] + p["addend"] - START - p["offset"])
    return bytes(out)


def derive() -> tuple[dict, bytes]:
    node = Node()
    src = json.loads((SOURCE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_269_0204)["records"][0]
    body = (SOURCE / "bodies.bin").read_bytes()[src["source_offset"]:][:src["bytes"]]
    assert sha(body) == src["source_body_sha256"] and (src["start"], src["end"]) == (START, END)
    call, table = src["relocations"]
    assert (call["role"], table["role"]) == ("call", "jump_table") and len(table["entries"]) == VARIANTS
    found = find_callee(node, call["target_va"])
    places = [dict(offset=call["offset"], kind=call["kind"], addend=call["addend"], target=found["callee"]),
              dict(offset=table["offset"], kind=table["kind"], addend=table["addend"],
                   target=find_table(node, table["entries"]))]
    target, linked = node.code(START), link(body, places)
    assert linked == target, "linked body differs from the node"
    wrong = [c for c in found["copies"] if c != found["callee"]]
    rejected = sum(link(body, [dict(places[0], target=c), places[1]]) != target for c in wrong)
    shifted = sum(link(body, [dict(p, target=p["target"] + 8) if p is q else p for p in places]) != target for q in places)
    assert rejected == len(wrong) and shifted == len(places), "a wrong placement was accepted"
    rec = dict(schema_version=1, issue=3909, target_sha256=NODE_SHA, start=START, end=END,
               source_body_sha256=sha(body), linked_body_sha256=sha(linked), target_body_sha256=sha(target),
               equal_before=sum(a == b for a, b in zip(body, target)), equal_after=len(linked), placements=places,
               callee_copies=len(found["copies"]), witness=found["witness"],
               rejected_callee_copies=rejected, rejected_shifts=shifted)
    return rec, linked


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    rec, linked = derive()
    js = json.dumps(rec, indent=1) + "\n"
    if a.write:
        (HERE / "records.json").write_text(js)
        (HERE / "linked.bin").write_bytes(linked)
    assert (HERE / "records.json").read_text() == js, "records.json differs"
    assert (HERE / "linked.bin").read_bytes() == linked, "linked.bin differs"
    print(js, end="")


if __name__ == "__main__":
    main()
