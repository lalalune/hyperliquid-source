#!/usr/bin/env python3
"""Static #115 event call graph, exception record and historical #3914 comparison gaps."""
import argparse
import bisect
import collections
import csv
import hashlib
import io
import json
import mmap
from pathlib import Path
import re
import struct

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WI = Path("research/work-items")
INV = WI / "RE-010-node115-l1-shared-mapped-inventory/inventory.tsv"
OWNER = WI / "RE-001-node115-function-owners/owners.tsv.gz"
CURRENT = "7f21f18d2f99514a8d8d5c84635931ecb883bada"
REVIEW = "b7afab26968638c5f50e58fd5f8796fe725a398a"
HIST = "d8fa16863642aacf21b7ac3654e6eab66490bf99"
EVENT = 0x421DC00
UINT = 0x44E6AF0
PLACERS = {0x23E88A0, 0x23EA310, 0x58FABD0, 0x58FC770, 0x58FE4D0, 0x5900070}
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def check(truth, message):
    if not truth:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def tab(rows):
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=rows[0], delimiter="\t", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


def u32(b, offset):
    return struct.unpack_from("<I", b, offset)[0]


def rel(b, offset):
    return offset + struct.unpack_from("<i", b, offset)[0]


class Binary:
    """Read only this capture's .eh_frame_hdr encoding and sdata4 FDEs."""
    def __init__(self, m):
        check(digest(m) == SHA, "node digest")
        self.m = m
        elf = ELFFile(m)
        sec = elf.get_section_by_name(".text")
        self.lo = sec["sh_addr"]
        self.hi = self.lo + sec["sh_size"]
        self.delta = self.lo - sec["sh_offset"]
        plt = elf.get_section_by_name(".plt")
        self.plt_delta = plt["sh_addr"]-plt["sh_offset"]
        for section in (".eh_frame_hdr", ".eh_frame", ".gcc_except_table"):
            s = elf.get_section_by_name(section)
            check(s["sh_addr"] == s["sh_offset"], "unwind coordinate")
        h = elf.get_section_by_name(".eh_frame_hdr")["sh_addr"]
        check(m[h:h+4] == bytes.fromhex("011b033b") and u32(m,h+8) == 135313, "FDE header")
        self.frames = {}
        for off in range(h+12, h+12+8*u32(m,h+8), 8):
            va, ptr = struct.unpack_from("<ii", m, off)
            va += h
            ptr += h
            check(rel(m, ptr+8) == va and u32(m, ptr) >= 13, "FDE address")
            self.frames[va] = (va + u32(m, ptr+12), ptr)
        self.starts = sorted(self.frames)
        check(len(self.starts) == 135313, "duplicate FDE")
        self.slots = {}
        self.reverse = collections.defaultdict(list)
        for name in (".rela.dyn", ".rela.plt"):
            sec = elf.get_section_by_name(name)
            syms = elf.get_section(sec["sh_link"])
            for offset in range(sec["sh_offset"], sec["sh_offset"] + sec["sh_size"], 24):
                slot, info, addend = struct.unpack_from("<QQq", m, offset)
                kind = info & 0xffffffff
                if kind == 8:
                    self.reverse[addend].append(slot)
                if slot in (0x64df480, 0x64df490, 0x64df4c0, 0x64e0140, 0x64e0148, 0x64e0150, 0x64df508, 0x64df4a0, 0x64ee178, 0x64efa28):
                    dest = hex(addend) if kind == 8 else syms.get_symbol(info >> 32).name
                    self.slots[slot] = (kind, dest, m[offset:offset+24].hex())

    def code(self, start, end):
        check(self.lo <= start < end <= self.hi, "text bounds")
        return self.m[start-self.delta:end-self.delta]

    def decode(self, start):
        end, _ = self.frames[start]
        body = self.code(start, end)
        ops = list(CS.disasm_lite(body, start))
        check(ops and ops[-1][0] + ops[-1][1] == end, "incomplete " + hex(start))
        return ops

    def incoming(self):
        targets = PLACERS | {EVENT, UINT}
        hits = collections.defaultdict(list)
        lo, hi = self.lo-self.delta, self.hi-self.delta
        for op in (b"\xe8", b"\xe9"):
            p = self.m.find(op, lo, hi-4)
            while p != -1:
                dst = rel(self.m, p+1) + 4 + self.delta
                if dst in targets:
                    site = p+self.delta
                    owner = self.starts[bisect.bisect_right(self.starts,site)-1]
                    check(site < self.frames[owner][0], "xref outside FDE")
                    hits[owner].append((site, dst))
                p = self.m.find(op, p+1, hi-4)
        for owner, edges in sorted(hits.items()):
            ops = self.decode(owner)
            indices = {op[0]: j for j, op in enumerate(ops)}
            for site, dst in sorted(edges):
                check(site in indices, "interior xref")
                j = indices[site]
                check(ops[j][2:] == ("call", hex(dst)), "xref kind")
                yield owner, ops, j, dst


def locate(ops, expr, last=True):
    hits = [(i, m) for i, (_, _, op, arg) in enumerate(ops)
            if (m := re.fullmatch(expr, op + " " + arg))]
    check(hits, "missing " + expr + " before " + hex(ops[-1][0]))
    return hits[-1 if last else 0]


def argument_path(image, caller, ops, j):
    site = ops[j][0]
    start = j-11
    seq = ops[start:j]
    k, match = locate(seq, r"cmp dword ptr \[(\w+)\], 1")
    guard = match[1]
    jump, m = locate(seq, r"jne (0x\w+)")
    skip = int(m[1],16)
    check(k < jump and all(op in ("mov", "lea") for _,_,op,_ in seq[k+1:jump]), "guard flags")
    check(skip in {i[0] for i in ops} and skip > site, "guard skip")
    check(all(op in ("mov","lea","movzx","xor") for _,_,op,_ in seq[jump+1:]), "fallthrough")
    a, ma = locate(seq, r"mov rdx, qword ptr \[(\w+) \+ 0x28\]")
    b, mb = locate(seq, r"mov rcx, qword ptr \[(\w+) \+ 8\]")
    mode, mm = locate(seq, r"movzx esi, (.*)")
    base = ma[1]
    check(jump < b < a < mode and mb[1] in (base, guard), "arg bases")
    origin = start+k
    source = mm[1]
    if source in ("bpl","sil","al"):
        dst = {"bpl":"ebp","sil":"esi","al":"eax"}[source]
        q, found = locate(ops[:start+mode], rf"movzx {dst}, byte ptr \[(\w+) \+ (0x\w+)\]")
        origin = min(origin,q)
        source = f"byte ptr [{found[1]} + {found[2]}]"
        check(q >= j-42 and not any(op == "call" for _,_,op,_ in ops[q:j]), "mode origin")
    mem = re.fullmatch(r"byte ptr \[(\w+) \+ (0x\w+)\]", source)
    check(mem is not None, "mode memory")
    if guard != base:
        q, _ = locate(ops[:start+b], rf"mov {base}, {guard}")
        check(q >= j-15, "base alias")
        origin = min(origin, q)
    if mem[2] in ("0xb9a","0x170a"):
        check(mem[1] in (guard, base), "mode base")
        mode_field = "state+" + mem[2]
    else:
        check(mem[1] == "r14" and mem[2] in ("0x34","0x48"), "separate mode")
        q, _ = locate(ops[:start+b], rf"mov {base}, qword ptr \[r14( \+ 0x10)?\]")
        origin = min(origin,q)
        mode_field = "outer+" + mem[2]
    c, mc = locate(seq, r"(xor r8d, r8d|mov r8, qword ptr \[(\w+) \+ 0x58\])")
    check(c > jump, "r8 definition")
    third = f"[{mc[2]}+0x58]" if mc[2] else "zero"
    begin = ops[origin][0]
    return dict(caller=hex(caller), site=hex(site), guard=hex(seq[k][0]), skip=hex(skip),
                state=base, mode=mode_field, third=third, begin=hex(begin),
                raw=image.code(begin,site+5).hex())


def upper_path(image, caller, ops, j, dest):
    site = ops[j][0]
    seq = ops[j-34:j]
    _, match = locate(seq, r"lea r8, \[rsp \+ (0x\w+)\]")
    slot = int(match[1],16)
    store, reg = locate(seq, rf"mov\w+ xmmword ptr \[rsp \+ {slot+0x50:#x}\], (xmm\d+)")
    load, src = locate(seq[:store], rf"mov\w+ {reg[1]}, xmmword ptr \[(\w+) \+ (0x\w+)\]")
    src_off = int(src[2],16) + 8
    begin = seq[load][0]
    return dict(caller=hex(caller), site=hex(site), callee=hex(dest),
                r8=hex(slot), copy_source=src[1]+"+"+hex(src_off), begin=hex(begin),
                raw=image.code(begin,site+5).hex())


def lsda_rows(raw, extent, boundaries):
    check(raw[:3] == b"\xff\xff\x01" and len(raw) == raw[3]+4, "LSDA format")
    vals = []
    value = bits = 0
    for byte in raw[4:]:
        value |= (byte & 127) << bits
        if byte < 128:
            vals.append(value)
            value = bits = 0
        else:
            bits += 7
    check(bits == 0 and len(vals) % 4 == 0, "LSDA fields")
    rows = [vals[i:i+4] for i in range(0,len(vals),4)]
    pos = 0
    for start, size, pad, action in rows:
        check(start == pos and action == 0 and size > 0 and pad in boundaries, "LSDA site")
        pos += size
        check(pos in boundaries, "LSDA boundary")
    check(pos == extent, "LSDA extent")
    return rows


def event_record(image):
    m = image.m
    end, fp = image.frames[EVENT]
    cp = fp + 4 - u32(m,fp+4)
    lp = rel(m,fp+17)
    check((end, fp, cp, lp) == (0x421e171, 0x1297afc, 0x103d604, 0x332ce0), "event frames")
    check(m[fp+16] == 4 and m[cp+9:cp+14] == b"zPLR\0" and m[cp+18] == 0x9b, "CIE fields")
    ops = image.decode(EVENT)
    boundaries = {op[0]-EVENT for op in ops} | {end-EVENT}
    sites = m[lp:lp+4+m[lp+3]]
    rows = lsda_rows(sites,end-EVENT,boundaries)
    expected = {
        0x64df480: (8, "0x6355830"),
        0x64df490: (8, "0x141e251"),
        0x64df4c0: (8, "0x1680cab"),
        0x64e0140: (8, "0x169e350"),
        0x64df4a0: (8, "0x635de30"),
        0x64e0148: (8, "0x5cda910"),
        0x64e0150: (8, "0x5cdad40"),
        0x64df508: (6, "memcpy"),
        0x64ee178: (7, "_Unwind_Resume"),
        0x64efa28: (8, "0x5cad7b0"),
    }
    check({s:v[:2] for s,v in image.slots.items()} == expected, "slot bindings")
    check(rel(m,cp+19) == 0x64efa28, "personality pointer")
    calls = []
    for va, n, op, args in ops:
        if op.startswith("j"):
            check(int(args,16) - EVENT in boundaries, "event internal branch")
        if op != "call":
            check("rip" not in args and "fs:" not in args and "gs:" not in args, "unexpected data")
            continue
        b = image.code(va,va+n)
        check(b[0] == 0xe8 or b[:2] == b"\xff\x15", "call encoding")
        address = va+n+struct.unpack("<i",b[-4:])[0]
        slot = None
        if b[0] != 0xe8:
            slot = address
        elif address == 0x63f0a50:
            plt = address-image.plt_delta
            check(m[plt:plt+2] == b"\xff\x25", "PLT encoding")
            slot = rel(m,plt+2) + 4 + image.plt_delta
            check(slot == 0x64ee178, "PLT slot")
        else:
            check(address in (UINT,0x38d3100), "direct helper")
        dest = image.slots[slot][1] if slot else hex(address)
        pad, = [p for a,w,p,_ in rows if a <= va-EVENT < a+w]
        check(bool(pad) == (dest in ("0x5cda910","0x5cdad40")), "unexpected cleanup")
        calls.append(dict(site=hex(va), raw=b.hex(), operand_offset=va+n-4-EVENT,
                          referent=hex(address), slot=hex(slot) if slot else None, destination=dest,
                          landing_pad=hex(EVENT+pad) if pad else None))
    check(len(calls) == 11, "call completeness")
    return dict(start=hex(EVENT), end=hex(end), instructions=len(ops),
                body_sha256=digest(image.code(EVENT,end)), calls=calls,
                rela={hex(s):v for s,v in image.slots.items()},
                cie_va=hex(cp),cie=m[cp:cp+4+u32(m,cp)].hex(),
                fde_va=hex(fp),fde=m[fp:fp+4+u32(m,fp)].hex(),
                lsda_va=hex(lp),lsda=sites.hex(),sites=rows)


def placement(image, caller, ops):
    idx = [i for i,op in enumerate(ops) if op[2:] == ("call",hex(EVENT))]
    check(len(idx) == 2, "placement pair")
    zero, loaded = idx
    k, match = locate(ops[:zero], r"je (0x\w+)")
    guard = int(match[1],16)
    z, _ = locate(ops[:zero],r"cmp dword ptr \[\w+\], 1")
    l, _ = locate(ops[:loaded],r"cmp dword ptr \[\w+\], 1")
    check(guard == ops[l][0] and ops[k+2][2] == "jne" and k+3 == z, "selector branches")
    tag = re.fullmatch(r"(\w+), 1",ops[k+1][3])[1]
    and_i, _ = locate(ops[:k],rf"and {tag}, rax")
    check(ops[and_i-1][2:] == ("sar",f"{tag}, 0x3f"), "selector high bit")
    check(all(ins[2] == "mov" for ins in ops[and_i+1:k]),"selector flags")
    begin, lea = locate(ops[:and_i], r"lea rax, \[(rdx|rbx) \+ (\w+)\]")
    check(ops[begin+1][2:] == ("inc","rax"), "selector increment")
    if tag != lea[2]:
        check(ops[begin+2][2:] == ("mov",f"{tag}, {lea[2]}"), "selector word")
    hi, _ = locate(ops[:begin], rf"movabs {lea[1]}, 0x8000000000000000")
    check(ops[hi-1][2] == "call" and ops[hi+2][2] == "jne", "engine edge")
    after = next(i for i,row in enumerate(ops) if hex(row[0]) == ops[hi+2][3])
    check(all(op not in ("call","jmp") and not arg.startswith(lea[1]+",")
              for _,_,op,arg in ops[after:begin]), "high marker")
    r, rr = locate(ops[:loaded],r"mov r8, qword ptr \[(\w+) \+ 0x58\]")
    reload, m = locate(ops[:r],rf"mov {rr[1]}, qword ptr \[rsp \+ (0x\w+)\]")
    save, saved = locate(ops[:reload],rf"mov qword ptr \[rsp \+ {m[1]}\], (\w+)")
    move = save
    if saved[1] != "r8":
        move,_ = locate(ops[:save],rf"mov {saved[1]}, r8")
    def snippet(i,t):
        return [hex(ops[i][0]),image.code(ops[i][0],ops[t][0]+ops[t][1]).hex()]
    return dict(placer=hex(caller),capture=snippet(move,move),save=snippet(save,save),
                reload=snippet(reload,reload),load=snippet(r,r),slot=m[1],
                engine=snippet(hi-1,hi+2),selector=snippet(begin,k+2),
                zero_site=hex(ops[zero][0]),load_site=hex(ops[loaded][0]))


def event_comparison(obj, target):
    from adapter import relocations, unwind
    elf = ELFFile(io.BytesIO(obj.read_bytes()))
    pointers = {o:(k,a,s) for o,k,a,s in relocations(elf,".eh_frame")}
    ptr, = [p for p,r in pointers.items() if r == (2,0,".text.event_context")]
    cp,cie,fde = unwind(elf.get_section_by_name(".eh_frame").data(),ptr-8)
    check(pointers[ptr+9] == (2,0,".gcc_except_table.event_context"), "event exception record")
    check(pointers[cp+19] == (2,0,"DW.ref.rust_eh_personality"), "event CIE")
    lsda = elf.get_section_by_name(".gcc_except_table.event_context").data()
    text = elf.get_section_by_name(".text.event_context").data()
    boundaries = {op[0] for op in CS.disasm_lite(text,0)} | {len(text)}
    check(u32(fde,12) == len(text),"event object extent")
    rows = lsda_rows(lsda,len(text),boundaries)
    target_cie = bytes.fromhex(target["cie"])
    target_fde = bytes.fromhex(target["fde"])
    check(cie[:19]+cie[23:] == target_cie[:19]+target_cie[23:],"event CIE residual")
    check(len(fde) == len(target_fde), "event FDE length")
    residual = [[off,a,b] for off,(a,b) in enumerate(zip(fde,target_fde))
                if a!=b and not (4<=off<12 or 17<=off<21)]
    return dict(source_text_sha256=digest(text),length=len(text),cie=cie.hex(),fde=fde.hex(),
                lsda=lsda.hex(),sites=rows,source_target_fde_residual=residual)


EXPECTED_OFFLINE_LOG_EXACT = ['RE-001-i3914-pair23-B-event-edges', 'Target Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'Repository HEAD at final static replay', 'dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07', 'Python 3.12.14 Capstone 5.0.7 pyelftools 0.33', 'bash work/paired23/tasks/3914-B/overlay/research/work-items/RE-001-i3914-pair23-B-event-edges/rebuild.sh work/paired23/tasks/3914-B/rebuild1', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: aarch64-apple-darwin', 'release: 1.95.0', 'LLVM version: 22.1.2', 'bash work/paired23/tasks/3914-B/overlay/research/work-items/RE-001-i3914-pair23-B-event-edges/rebuild.sh work/paired23/tasks/3914-B/rebuild2', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: aarch64-apple-darwin', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Earlier probe dependency audit (separate from the new verifier)', 'sha256sum -c research/work-items/RE-001-i3914-l1-shared-rebuild-uint-triple/DEPENDENCIES.sha256', 'exit 1, mismatches below. Neither parser is used by this packet.', 'tools/elf_index.py: FAILED', 'tools/fde_extents.py: FAILED', 'python3 -B work/paired23/tasks/3914-B/overlay/research/work-items/RE-001-i3914-pair23-B-event-edges/verify.py --write --objects work/paired23/tasks/3914-B/rebuild1 work/paired23/tasks/3914-B/rebuild2 --event-object work/paired23/tasks/3914-A/event-context.IqXix7YG/build1/context.o', 'RE-001-i3914-pair23-B-event-edges node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'Vendored source files in prior probe dependency list match 1019', 'adapter object matches e657777088f7eba548418f62d3007591156889f007e577fabc6142dd3f08a802', 'adapter object matches e657777088f7eba548418f62d3007591156889f007e577fabc6142dd3f08a802', 'role A event unwind comparison recorded or checked', '0x44e6af0 324 bytes; 11 relocations; placed text, LSDA and CFI agree', '0x3d8fae0 401 bytes; 7 relocations; placed text, LSDA and CFI agree', '0x44e3500 192 bytes; 6 relocations; placed text, LSDA and CFI agree', 'corruption controls rejected 8', 'event {"callers": 105, "calls": 126, "constant_zero": 120, "mode_fields": {"outer+0x34": 2, "outer+0x48": 1, "state+0x170a": 41, "state+0xb9a": 82}, "upper_edges": 18}', 'registry {"direct_sites": 1506, "distinct_outbound": 573, "inventory": {"bytes": {"dependency": 4022, "first-party": 48775, "missing": 157755}, "starts": {"dependency": 4, "first-party": 45, "missing": 34}}, "missing_by_owner_grade": {"lead": 58, "proved": 16, "unknown": 7}, "outbound": {"bytes": {"dependency": 74844, "first-party": 29572, "missing": 300249}, "starts": {"dependency": 100, "first-party": 32, "missing": 47}}, "outbound_missing_at_review": 154}', 'No captured binary execution. No acceptance gate change.', 'python3 -B work/paired23/tasks/3914-B/overlay/research/work-items/RE-001-i3914-pair23-B-event-edges/verify.py', 'RE-001-i3914-pair23-B-event-edges node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '0x44e6af0 324 bytes; 11 relocations; placed text, LSDA and CFI agree', '0x3d8fae0 401 bytes; 7 relocations; placed text, LSDA and CFI agree', '0x44e3500 192 bytes; 6 relocations; placed text, LSDA and CFI agree', 'corruption controls rejected 8', 'event {"callers": 105, "calls": 126, "constant_zero": 120, "mode_fields": {"outer+0x34": 2, "outer+0x48": 1, "state+0x170a": 41, "state+0xb9a": 82}, "upper_edges": 18}', 'registry {"direct_sites": 1506, "distinct_outbound": 573, "inventory": {"bytes": {"dependency": 4022, "first-party": 48775, "missing": 157755}, "starts": {"dependency": 4, "first-party": 45, "missing": 34}}, "missing_by_owner_grade": {"lead": 58, "proved": 16, "unknown": 7}, "outbound": {"bytes": {"dependency": 74844, "first-party": 29572, "missing": 300249}, "starts": {"dependency": 100, "first-party": 32, "missing": 47}}, "outbound_missing_at_review": 154}', 'No captured binary execution. No acceptance gate change.', 'python3 -B work/paired23/tasks/3914-B/overlay/research/work-items/RE-001-i3914-pair23-B-event-edges/verify.py --objects work/paired23/tasks/3914-B/rebuild1 work/paired23/tasks/3914-B/rebuild2 --event-object work/paired23/tasks/3914-A/event-context.IqXix7YG/build1/context.o --check-registry', 'RE-001-i3914-pair23-B-event-edges node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'Three local Git registries match snapshots.tsv', 'Vendored source files in prior probe dependency list match 1019', 'adapter object matches e657777088f7eba548418f62d3007591156889f007e577fabc6142dd3f08a802', 'adapter object matches e657777088f7eba548418f62d3007591156889f007e577fabc6142dd3f08a802', 'role A event unwind comparison recorded or checked', '0x44e6af0 324 bytes; 11 relocations; placed text, LSDA and CFI agree', '0x3d8fae0 401 bytes; 7 relocations; placed text, LSDA and CFI agree', '0x44e3500 192 bytes; 6 relocations; placed text, LSDA and CFI agree', 'corruption controls rejected 8', 'event {"callers": 105, "calls": 126, "constant_zero": 120, "mode_fields": {"outer+0x34": 2, "outer+0x48": 1, "state+0x170a": 41, "state+0xb9a": 82}, "upper_edges": 18}', 'registry {"direct_sites": 1506, "distinct_outbound": 573, "inventory": {"bytes": {"dependency": 4022, "first-party": 48775, "missing": 157755}, "starts": {"dependency": 4, "first-party": 45, "missing": 34}}, "missing_by_owner_grade": {"lead": 58, "proved": 16, "unknown": 7}, "outbound": {"bytes": {"dependency": 74844, "first-party": 29572, "missing": 300249}, "starts": {"dependency": 100, "first-party": 32, "missing": 47}}, "outbound_missing_at_review": 154}', 'No captured binary execution. No acceptance gate change.', 'Offline replay PASS']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    from adapter import compare, controls, extract, PROBE
    from registry import archive, reconcile
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write",action="store_true",help="explicitly author static record files")
    parser.add_argument("--check-registry",action="store_true",help="read three archived revisions")
    parser.add_argument("--objects",nargs=2,type=Path,help="two output directories from rebuild.sh")
    parser.add_argument("--event-object",type=Path,help="optional role A context.o")
    args = parser.parse_args()
    print(HERE.name,"node115",SHA)
    def record(filename,data):
        path = HERE / filename
        output = data if isinstance(data,str) else json.dumps(data,indent=2,sort_keys=True)+"\n"
        if args.write:
            path.write_text(output)
        else:
            check(path.read_text()==output,"evidence differs: "+filename)
    with NODE.open("rb") as fh, mmap.mmap(fh.fileno(),0,access=mmap.ACCESS_READ) as m:
        image = Binary(m)
        event = event_record(image)
        incoming, upper, adapter_calls = [], [], []
        for caller,ops,j,dest in image.incoming():
            if dest == EVENT:
                incoming.append(argument_path(image,caller,ops,j))
            elif dest == UINT:
                adapter_calls.append((caller,ops[j][0]))
            else:
                upper.append(upper_path(image,caller,ops,j,dest))
        check(adapter_calls == [(EVENT,0x421dd15)], "Uint caller")
        check(not any(image.reverse[t] for t in PLACERS|{EVENT,UINT}), "relocated pointer")
        check(len(incoming)==126 and len(upper)==18, "caller completeness")
        check({int(x["caller"],16) for x in incoming if x["third"]!="zero"}==PLACERS,"loaded paths")
        record("event-sites.tsv",tab(incoming))
        record("placement-sites.tsv",tab(upper))
        record("selectors.json",[placement(image,v,image.decode(v)) for v in sorted(PLACERS)])
        registry = (HERE/"snapshots.tsv").read_text()
        if args.check_registry:
            check(archive(image)==registry, "pinned registry")
            print("Three local Git registries match snapshots.tsv")
        gaps, counts = reconcile(image,registry)
        record("gaps.tsv",gaps)
        compiler = json.loads((HERE/"compiler.json").read_text())
        if args.objects:
            count = 0
            for entry in (PROBE/"DEPENDENCIES.sha256").read_text().splitlines():
                expected, name = entry.split("  ",1)
                if name.startswith("src/"):
                    check(digest(Path(name).read_bytes())==expected,"changed probe dependency: "+name)
                    count += 1
            check(count > 0, "empty source dependencies")
            print("Vendored source files in prior probe dependency list match", count)
            for output in args.objects:
                obj, = output.glob("libdriver.*candidate*.o")
                rebuilt = extract(obj)
                check(compiler==rebuilt, "compiler record differs")
                print("adapter object matches",rebuilt["object_sha256"])
        if args.event_object:
            record("event-negative.json",event_comparison(args.event_object,event))
            print("role A event unwind comparison recorded or checked")
        results = compare(image,compiler)
        tests = controls(image,compiler)
        event_counts = dict(calls=len(incoming),callers=len(set(x["caller"] for x in incoming)),
                            mode_fields=collections.Counter(x["mode"] for x in incoming),
                            constant_zero=sum(x["third"]=="zero" for x in incoming),
                            upper_edges=len(upper))
        inputs = {p.as_posix(): digest(p.read_bytes()) for p in (
            INV,OWNER,PROBE/"candidate.rs",PROBE/"driver.rs",PROBE/"DEPENDENCIES.sha256")}
        record("records.json",dict(sha256=SHA,inputs=inputs,registry_commits=[HIST,REVIEW,CURRENT],
               snapshots_sha256=digest(registry.encode()),event=event,callers=event_counts,
               coverage=counts,adapter=results,controls=tests))
        for v,row in results.items():
            print(v,row["size"],"bytes;",row["relocations"],"relocations; placed text, LSDA and CFI agree")
        print("corruption controls rejected",len(tests))
        print("event",json.dumps(event_counts,sort_keys=True))
        print("registry",json.dumps(counts,sort_keys=True))
        print("No captured binary execution. No acceptance gate change.")


if __name__ == "__main__":
    main()
