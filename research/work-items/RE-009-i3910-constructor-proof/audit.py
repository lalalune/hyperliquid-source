#!/usr/bin/env python3
"""Search for input-independent code and data labels, including interior PCs."""
from bisect import bisect_right
from collections import Counter
from io import BytesIO
import json

import capstone
from capstone.x86 import X86_OP_MEM, X86_REG_RIP, X86_OP_IMM
from elftools.elf.elffile import ELFFile
import numpy as np

from layout import HERE, check
from evidence import prepare
from survey import ELF, TARGET, sha, predict, word

assert __debug__
TEXT_SIZE = 1056


def scan(node, addresses):
    elf = ELFFile(BytesIO(node.image))
    target = set(addresses)
    assert len(target) == 6
    def owner(pc):
        return next((a for a in target if a <= pc < a+TEXT_SIZE), None)
    rows = {}
    unindexed = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    sections = [s for s in elf.iter_sections() if s["sh_flags"] & 2 and s["sh_type"] != "SHT_NOBITS"]
    code = [s for s in sections if s["sh_flags"] & 4]
    # No old registry, call map or constructor bytes are used for this sweep.
    count, hits = Counter(), []
    for s in sections:
        if s["sh_type"] == "SHT_RELA":
            for r in s.iter_relocations():
                count["dynamic_relocations"] += 1
                if owner(r["r_addend"]) or owner(r["r_offset"]):
                    hits.append([s.name, r["r_offset"], r["r_addend"]])
        if s["sh_type"] == "SHT_DYNSYM":
            for sym in s.iter_symbols():
                count["dynamic_symbols"] += 1
                if owner(sym["st_value"]):
                    hits.append([s.name, sym.name, sym["st_value"]])
        data = s.data()
        base = s["sh_addr"]
        potential = set()
        for index in range(0, len(data)-3, 1 << 19):
            n = min(len(data)-index-3, 1 << 19)
            v = np.ndarray(shape=n, buffer=data, dtype="<i4", offset=index, strides=(1,))
            # A file-backed 64-bit absolute pointer must begin with this dword.
            # At a PC-relative disp32, the instruction end is 4..15 bytes ahead.
            is_code = bool(s["sh_flags"] & 4)
            if is_code:
                p = v + np.arange(base+index, base+index+n, dtype=np.int64)
            mask = np.zeros(n, dtype=bool)
            for start in target:
                mask |= (v >= start) & (v < start+TEXT_SIZE)
                if is_code:
                    mask |= (p >= start-15) & (p < start+TEXT_SIZE-3)
            for hit in np.flatnonzero(mask):
                i = index+int(hit)
                if data[i+4:i+8] == bytes(4) and owner(word(data, i)):
                    hits.append(["absolute64", s.name, base+i, word(data, i)])
                if is_code:
                    potential.add(base+i)
        if is_code:
            count["candidate_fields"] += len(potential)
            # rel8 transfers need only be examined near the target intervals.
            for a in target:
                if base <= a < base+len(data):
                    potential.update(range(a-143, a+TEXT_SIZE+143))
            candidates = set()
            for addr in potential:
                f = node.starts[bisect_right(node.starts, addr)-1]
                if f <= addr < f+node.length[f]:
                    candidates.add(f)
                else:
                    count["outside_index_bytes"] += 1
                    unindexed.append(addr)
                    for p in range(max(addr-14, base), addr+1):
                        for i in md.disasm(data[p-base:p-base+15], p, count=1):
                            if i.address+i.size <= addr:
                                continue
                            for op in i.operands:
                                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                                    dest = i.address+i.size+i.disp
                                elif op.type == X86_OP_IMM:
                                    dest = op.imm
                                else:
                                    continue
                                if owner(dest):
                                    hits.append(["outside index", addr, p, i.mnemonic, i.op_str, dest])
            def inspect(f, span):
                end = f
                for i in md.disasm(span, f):
                    end = i.address+i.size
                    for op in i.operands:
                        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                            dest = end+i.disp
                        elif op.type == X86_OP_IMM:
                            dest = op.imm
                        else:
                            continue
                        if owner(dest) and owner(i.address) != owner(dest):
                            hits.append(["code", f, i.address, i.mnemonic, i.op_str, dest])
                if end != f+len(span):
                    count["incomplete_fdes"] += 1
            for f in sorted(candidates):
                count["decoded_fdes"] += 1
                inspect(f, node.read(f, node.length[f]))
    rows["references"] = hits
    rows["outside_index"] = sorted(unindexed)
    ro = elf.get_section_by_name(".rodata")
    buf, data_base = ro.data(), ro["sh_addr"]
    tables = set()
    # Conservative raw LEA RIP search, including potential non-instruction
    # boundaries. Test tables of contiguous signed dwords from each base.
    for s in code:
        b = s.data()
        k = b.find(b"\x8d")
        while k >= 0 and k+6 <= len(b):
            if b[k+1] & 0xc7 == 5:
                to = s["sh_addr"] + k + 6 + word(b, k+2)
                if data_base <= to <= data_base+len(buf)-4:
                    tables.add(to)
            k = b.find(b"\x8d", k+1)
    count["rodata_lea_bases"] = len(tables)
    jumps = []
    # Each valid suffix is long in concatenated switch tables. Index ranges
    # of 2**k dwords to compute the same first failing word for all starts.
    # Scan four congruence classes so an anchor need not be word-aligned.
    for shift in range(4):
        anchors = np.array(sorted(a for a in tables if (a-data_base) % 4 == shift), dtype=np.int64)
        if not len(anchors):
            continue
        words = np.frombuffer(buf, dtype="<i4", offset=shift, count=(len(buf)-shift)//4)
        low, high = words, words
        levels = []
        step = 1
        while len(low):
            levels.append((step, low, high))
            low, high = np.minimum(low[:-step], low[step:]), np.maximum(high[:-step], high[step:])
            step *= 2
        begin = (anchors-data_base-shift)//4
        end = begin.copy()
        for step, low, high in reversed(levels):
            ix = np.flatnonzero(end < len(low))
            ok = (anchors[ix]+low[end[ix]] >= node.start) & (anchors[ix]+high[end[ix]] < node.start+len(node.text))
            end[ix[ok]] += step
        # Check the naive extents at the first, last and longest runs, and
        # verify both boundaries of every interval including zero-length ones.
        n = end-begin
        for k in {0, len(end)-1, int(n.argmax())}:
            test = words[begin[k]:end[k]].astype(np.int64)+anchors[k]
            assert np.all((test >= node.start) & (test < node.start+len(node.text)))
        ix = np.flatnonzero(end < len(words))
        limit = anchors[ix]+words[end[ix]]
        assert np.all((limit < node.start) | (limit >= node.start+len(node.text)))
        ix = np.flatnonzero(n > 0)
        last = anchors[ix]+words[end[ix]-1]
        assert np.all((last >= node.start) & (last < node.start+len(node.text)))
        count["relative_entries"] += int(n.sum())
        count["runs_of_two_or_more"] += int((n >= 2).sum())
        count["longest_run"] = max(int(n.max()), count["longest_run"])
        # Superset of entries landing anywhere in a target, at any of the
        # anchors for this alignment. Test exact base and extent next.
        for pc in sorted(target):
            mask = (words >= pc-anchors[-1]) & (words < pc+TEXT_SIZE-anchors[0])
            for j in np.flatnonzero(mask):
                lo, hi = np.searchsorted(anchors, [pc-int(words[j]), pc+TEXT_SIZE-int(words[j])])
                for k in range(lo, hi):
                    if begin[k] <= j < end[k]:
                        a = int(anchors[k])
                        jumps.append([a, data_base+shift+4*int(j), a+int(words[j])])
        del levels
    rows["table_references"] = jumps
    rows["counts"] = dict(count)
    return rows


def run():
    image = ELF.read_bytes()
    assert sha(image) == TARGET
    shapes = check(json.loads((HERE/"links.json").read_text()))
    def test(fill):
        node, _ = prepare(image, shapes[2], fill)
        ev = predict(node, *shapes[:2])
        return scan(node, ev["routers"]), set(ev["labelled"].values())
    a, positives = test(0)
    b, _ = test(0xcc)
    assert a == b
    assert not a["counts"].get("incomplete_fdes")
    assert len(a["references"]) == 4 and all(r[0] == "code" and r[3] == "call" for r in a["references"])
    assert {r[-1] for r in a["references"]} == positives and not a["table_references"]
    print("node 115", TARGET)
    print("numpy", np.__version__, "capstone", capstone.__version__)
    print(json.dumps(a, indent=2))
    print("PASS both fills, four disjoint direct calls and no other recovered label in the scanned classes")


if __name__ == "__main__":
    run()
