"""Classify all five populated-hash setters without their caller."""
from itertools import permutations
import json
import struct
import sys

from hold import A, B, C, D, WI, ROLES, FourHeld, neighbors, only, places, require, sha, witness, word

ARCHIVE = WI/"RE-009-i3910-dep-archive-callee"
sys.path.insert(0, str(ARCHIVE))
import placement as earlier


class SealedImage(earlier.uc.Image):
    """Reapply the archived placement to the already sealed image."""
    def __init__(self, t):
        require(t.sealed, "seal first")
        self.data = t.data
        self.secs = {s["name"]: s for s in t.sections}
        self.fdes = t.fdes
        self.view = t

    def frame(self, a):
        # Only the FDEs bracketing the hidden transaction FDE are needed.
        lo, before, hi, after = self.view.plans[A]["neighbors"]
        fde = self.fdes[a]["fde"]
        require((fde, a) in ((lo, before), (hi, after)), "outside frames")
        cie, lsda = neighbors(self.view, fde)
        blob = self._record_bytes(cie)
        raw, off = earlier.uc.blank_personality(blob, "zPLR")
        slot = cie+off+word(blob, off)
        name = earlier.uc.TARGET_NAMES[self.view.relative[slot]]
        return dict(fde=fde, cie_va=cie, lsda_va=lsda, cie=raw, personality=name)


def previous(t):
    model = json.loads((ARCHIVE/"build.json").read_bytes())["pair"]
    prepared, data, info = earlier.predict(SealedImage(t), model)
    return model, prepared, data, info


def op(q):
    return (q.mnemonic+" "+q.op_str).rstrip()


def template(t, pc, expected):
    body = t.body(pc)
    stream = {i.address-pc: i for i in t.disassemble(pc, body)}
    for off, text in expected.items():
        require(op(stream[off]) == text, f"{pc:#x} +{off:x} {text}")
    return dict(pc=pc, size=len(body), sha256=sha(body), offsets=sorted(expected))


def setter_abi(t, addresses, hashes):
    calls = {}
    setters = list(addresses)
    addresses = setters+list(hashes)
    for pc in addresses:
        edges = places(t, pc)
        table = edges[48]
        require(struct.unpack("<QQQ", t.read(table, 24)) == (0, 8, 8), "trait object layout")
        calls[pc] = dict(table=table, callbacks=[t.relative[table+24], t.relative[table+32]],
                         location=edges[55], once=t.relative[edges[64]])
    require(len({v["table"] for v in calls.values()}) == len(addresses), "distinct vtables")
    checks = []
    for pc in addresses:
        checks.append(template(t, pc, {
            0: "mov eax, dword ptr [rdi + 0x20]", 3: "test eax, eax", 5: f"jne {pc+8:#x}", 7: "ret",
            0x11: "mov qword ptr [rax], rsi", 0x14: "mov qword ptr [rax + 8], rdi",
            0x18: "add rdi, 0x20", 0x25: "lea rdx, [rsp + 8]", 0x2a: "mov qword ptr [rdx], rax",
            0x3b: "push 1", 0x3d: "pop rsi"}))
    for start, payload in hashes.items():
        # Only the +32 callable is invoked on the Once fast acquisition arm.
        pc = calls[start]["callbacks"][1]
        ix = 0x2d if payload == 0x90 else 0x2a
        checks.append(template(t, pc, {
            5: "mov rax, qword ptr [rdi]", 8: "mov rsi, qword ptr [rax]",
            0xb: "mov rbx, qword ptr [rax + 8]", 0xf: "mov qword ptr [rax], 0",
            0x16: "test rsi, rsi", 0x19: f"je {pc+ix+0x16:#x}",
            0x1b: f"lea rdx, [rsi + {payload:#x}]", 0x22: "mov rdi, rsp",
            ix: "movups xmm0, xmmword ptr [rsp]", ix+4: "movups xmm1, xmmword ptr [rsp + 0x10]",
            ix+9: "movups xmmword ptr [rbx + 0x10], xmm1", ix+13: "movups xmmword ptr [rbx], xmm0",
            ix+21: "ret"}))
        offset = 41 if payload == 0x90 else 38
        site, addr = t.external(pc)[offset]
        require(site.mnemonic == "call" and site.address + site.size == pc+ix, "hash call")
        dest = t.relative[addr] if payload == 0x90 else addr
        calls[start].update(signature_offset=payload, method_call=site.address, method_target=dest,
                            method_size=len(t.body(dest)))
    for pc in sorted({entry for start in setters for entry in calls[start]["callbacks"]}):
        checks.append(template(t, pc, {
            0: "mov rdx, qword ptr [rdi]", 3: "mov rcx, qword ptr [rdx]",
            6: "mov rax, qword ptr [rdx + 8]", 0xa: "mov qword ptr [rdx], 0",
            0x11: "test rcx, rcx", 0x14: f"je {pc+0x25:#x}", 0x16: "movups xmm0, xmmword ptr [rcx]",
            0x19: "movups xmm1, xmmword ptr [rcx + 0x10]",
            0x1d: "movups xmmword ptr [rax + 0x10], xmm1", 0x21: "movups xmmword ptr [rax], xmm0",
            0x24: "ret"}))
    pc = only({v["once"] for v in calls.values()})
    checks.append(template(t, pc, {
        0x11: "mov qword ptr [rbp - 0x50], rcx", 0x15: "mov qword ptr [rbp - 0x48], rdx",
        0x19: "mov rbx, rdi", 0x1c: "mov eax, dword ptr [rdi]", 0x22: "test esi, esi",
        0x24: f"je {pc+0x129:#x}", 0x38: f"jmp {pc+0x4d:#x}", 0x40: "or edx, 1",
        0x43: "lock cmpxchg dword ptr [rbx], edx", 0x47: f"je {pc+0xd8:#x}",
        0x4d: "mov ecx, eax", 0x4f: "and ecx, 3", 0x52: "mov edx, eax",
        0x54: "and edx, 4", 0x57: "lea esi, [rcx - 2]", 0x5a: "cmp esi, 2",
        0x5d: f"jb {pc+0x40:#x}", 0xde: "mov dword ptr [rbp - 0x40], 0",
        0xec: "mov rdi, qword ptr [rbp - 0x48]", 0xf0: "mov rax, qword ptr [rbp - 0x50]",
        0xf4: "call qword ptr [rax + 0x20]", 0xf7: "mov eax, dword ptr [rbp - 0x40]",
        0xfa: "xchg dword ptr [rbx], eax", 0xfc: "test al, 4", 0xfe: f"je {pc+0x11a:#x}"}))
    return calls, checks


def stack(x):
    return f"[rsp + {x:#x}]"


def state_checks(d, ix, state, initial):
    pos = ix-(4 if initial else 3)
    require(op(d[pos]) == f"mov dword ptr {stack(state)}, 3" and
            op(d[ix-2]) == f"mov eax, dword ptr {stack(state)}" and
            op(d[ix-1]) == "test eax, eax" and d[ix].mnemonic == "jne", "uninitialized branch")
    if initial:
        require(op(d[pos+1]) == f"lea r14, {stack(state-32)}", "hash destination")
    return d[pos].address


def transfer(t, prepared, info):
    # A is represented only by the independent object with 67 fields resolved.
    d = t.disassemble(A, prepared)
    index = {q.address-A: i for i, q in enumerate(d)}
    arms = info["metadata"]["arms"]
    labels = ["legacy", "2930", "1559", "4844", "7702"]
    payloads = [144, 160, 176, 208, 192]
    rows = []
    for field in info["relocations"]:
        off = field["offset"]
        i = index[off-1]
        require(d[i].mnemonic == "call" and d[i+1].mnemonic == "jmp", "setter return")
        branch = only(j for j, v in enumerate(d) if v.mnemonic == "jne" and
                      v.operands[0].imm == d[i-2].address)
        tag = arms.index(max(k for k in arms if k <= d[branch].address-A))
        payload = payloads[tag]
        first = only(j for j, v in enumerate(d) if v.mnemonic == "jne" and
                     A+arms[tag] < v.address < d[branch].address and
                     0x1007 <= v.operands[0].imm-A < 0x1328)
        hash_state = 0xb0+payload+72+32
        start = state_checks(d, first, hash_state, True)
        j = index[d[first].operands[0].imm-A]+2
        hash_call = d[j]
        hash_pc = hash_call.operands[0].imm
        role = info["initializers"][hash_pc]["role"]
        require(role == "hash_"+labels[tag] and op(d[j-2]) == "lea rsi, [rsp + 0xb0]" and
                op(d[j-1]) == "mov rdi, r14", "payload-specific initializer")
        require(op(d[j+1]) == f"mov ebp, dword ptr {stack(hash_state)}" and
                op(d[j+4]) == f"mov edx, {payload:#x}" and d[j+5].mnemonic == "call",
                "hash state reload")
        carried = 0x1f0+payload+72
        require(list(map(op, d[j+16:j+20])) == [
            "movups xmm0, xmmword ptr [r14]", "movups xmm1, xmmword ptr [r14 + 0x10]",
            f"movups xmmword ptr {stack(carried)}, xmm0",
            f"movups xmmword ptr {stack(carried+16)}, xmm1"], "retained initial hash")
        dest, src = (0x1f0, 0x10) if tag == 3 else (0x10, 0x330)
        k = branch-(7 if tag == 3 else 11)
        # After successful initialization EBP=0, so JA and JE fall through.
        # The last tag uses JNE directly in place of JE / JMP.
        require(op(d[j+20]) == "cmp ebp, 3" and d[j+21].mnemonic == "ja" and
                op(d[j+22]) == "cmp ebp, 1" and
                ([v.mnemonic for v in d[j+23:j+25]] == ["je", "jmp"] if tag != 4
                 else d[j+23].mnemonic == "jne"), "completed state checks")
        continuation = d[j+24-(tag == 4)].operands[0].imm
        require(index[continuation-A] == k-(14 if tag == 3 else 16) and
                all(v.mnemonic not in ("je", "jne", "jmp", "ret")
                    for v in d[index[continuation-A]:k]), "rejoin after hash")
        require(list(map(op, d[k:k+4])) == [
            f"movups xmm0, xmmword ptr {stack(carried)}",
            f"movaps xmmword ptr {stack(src)}, xmm0",
            f"movups xmm0, xmmword ptr {stack(carried+16)}",
            f"movaps xmmword ptr {stack(src+16)}, xmm0"], "setter input")
        state = state_checks(d, branch, dest+32, False)
        require(op(d[i-2]) == f"lea rdi, {stack(dest)}" and
                op(d[i-1]) == f"lea rsi, {stack(src)}", "setter parameters")
        require(d[i+1].operands[0].imm == d[branch+1].address, "rejoin")
        r = d[branch+1:branch+12]
        output = 16+payload+72
        require(op(r[0]) == "mov rbx, qword ptr [rsp + 0x48]" and
                op(r[1]) == "lea rdi, [rbx + 0x10]" and op(r[3]) == f"mov edx, {payload:#x}" and
                r[4].mnemonic == "call" and list(map(op, r[5:])) == [
                f"movups xmm0, xmmword ptr {stack(dest)}",
                f"movups xmm1, xmmword ptr {stack(dest+16)}",
                f"movups xmmword ptr [rbx + {output:#x}], xmm0",
                f"movups xmmword ptr [rbx + {output+16:#x}], xmm1",
                f"mov eax, dword ptr {stack(dest+32)}",
                f"mov dword ptr [rbx + {output+32:#x}], eax"], "output cache copy")
        rows.append(dict(tag=tag, role=role, payload=payload, first_store=start, first_state=hash_state,
                         hash_call=hash_call.address, hash_target=hash_pc, continuation=continuation,
                         carried=carried, source=src,
                         destination=dest, second_store=state, state=dest+32, call=d[i].address,
                         setter_offset=off, output=output, output_state=output+32,
                         cache_writes=[r[q].address for q in (7, 8, 10)]))
    require(sorted(v["tag"] for v in rows) == list(range(5)), "all five transaction tags")
    return rows


def other_family(t, info):
    # All same-shape initializers are found by the prior object census.
    aliases = info["aliases"]
    candidate = info["relocations"][0]["object_symbol"]
    all_entries = info["candidate_sets"][candidate]
    other = []
    for pc in all_entries:
        tab = places(t, pc)[48]
        funcs = [t.relative[tab+k] for k in (24, 32)]
        if all(len(t.body(f)) == 51 for f in funcs) and pc not in aliases:
            other.append(pc)
    require(len(other) == 5, "second same-shape family")
    origin = only(a for a in t.fdes if all(a <= s < t.fdes[a]["end"]
                  for s in [only(info["external_edges"][pc]["callers"]) for pc in other]))
    require(len(t.body(origin)) == 2145, "typed conversion extent")
    d = t.disassemble(origin, t.body(origin))
    ix = {v.address: i for i, v in enumerate(d)}
    edges = places(t, origin)
    jump = edges[286]
    arms = [jump+off for off in struct.unpack("<5i", t.read(jump, 20))]
    require(len(set(arms)) == 5 and all(a in ix for a in arms), "typed dispatch")
    template(t, origin, {0x122: "movsxd rcx, dword ptr [rax + r12*4]",
                         0x126: "add rcx, rax", 0x129: "jmp rcx",
                         0x579: "mov qword ptr [rbx], rax", 0x57c: "mov qword ptr [rbx + 8], 0"})
    found = {}
    for off, pc in edges.items():
        if pc not in other:
            continue
        i = ix[origin+off-1]
        branch = only(j for j, v in enumerate(d) if v.mnemonic == "jne" and
                      v.operands[0].imm == d[i-2].address)
        tag = arms.index(max(entry for entry in arms if entry <= d[branch].address))
        state_checks(d, branch, 0x100, False)
        require(op(d[i-2]) == "lea rdi, [rsp + 0xe0]" and op(d[i-1]) == "lea rsi, [rsp + 0x50]" and
                d[i+1].operands[0].imm == d[branch+1].address, "secondary setter")
        end = min(x for x in arms+[origin+0x579] if x > d[branch].address)
        tail = d[ix[end]-1]
        if end < origin+0x579:
            require(op(tail) == f"jmp {origin+0x579:#x}", "tag convergence")
            tail = d[ix[end]-2]
        require(op(tail) == ("xor eax, eax" if tag == 0 else f"mov eax, {tag}"), "typed output tag")
        found[pc] = dict(tag=tag, caller=origin, call=d[i].address, store=tail.address)
    require(sorted(x["tag"] for x in found.values()) == list(range(5)), "typed labels")
    return found


def guess(t, p, prepared, info, flows, other, tables):
    # No measured bytes or target digest are inputs to any order prediction.
    fields = info["relocations"]
    tags = [row["tag"] for row in flows]
    aliases = info["aliases"]
    names = {f["object_symbol"]: tag for f, tag in zip(fields, tags, strict=True)}
    rules = {}
    for order in ("function", "table"):
        def position(pc):
            return pc if order == "function" else tables[pc]["table"]
        def local(name):
            return p["helpers"][name]["linked_va"] if order == "function" else p["vtables"][name]["va"]
        labels = {
            "other": [other[pc]["tag"] for pc in sorted(other, key=position)],
            "probe": [names[name] for name in sorted(names, key=local)],
        }
        for kind, row in labels.items():
            by_tag = dict(zip(row, sorted(aliases, key=position), strict=True))
            rules[kind+"_"+order] = dict(labels=row, destinations=[by_tag[k] for k in tags])
    trials = {}
    for order in permutations(aliases):
        trial = bytearray(prepared)
        for r, dest in zip(fields, order, strict=True):
            off = r["offset"]
            require(r["kind"] == 4 and r["addend"] == -4, "setter field")
            struct.pack_into("<i", trial, off, dest-A-off-4)
        trials[order] = bytes(trial)
    require(len(set(trials.values())) == 120, "all permutations")
    for record in rules.values():
        record["sha256"] = sha(trials[tuple(record["destinations"])])
    # Only runtime-equivalent choices may be counted together.
    require(len({(tuple(tables[pc]["callbacks"]), tables[pc]["location"], tables[pc]["once"])
                 for pc in aliases}) == 1, "different observed transitive calls")
    return rules, trials


def reject_states(t, prepared, info, rows):
    d = {i.address: i for i in t.disassemble(A, prepared)}
    rejected = []
    for row in rows:
        for stage in ("first_store", "second_store"):
            pc = row[stage]
            i = d[pc]
            require(i.imm_size == 4 and i.operands[-1].imm == 3, "initial state")
            changed = bytearray(prepared)
            changed[pc-A+i.imm_offset] = 0
            try:
                transfer(t, bytes(changed), info)
            except ValueError as exc:
                require(str(exc) == "uninitialized branch", "wrong failure")
                rejected.append(dict(tag=row["tag"], stage=stage, store=pc, sha256=sha(changed)))
            else:
                raise ValueError("accepted pre-completed cache")
    require(len(rejected) == 10, "missing state mutation")
    return rejected


def predict(t):
    p, prepared, data, info = previous(t)
    rows = transfer(t, prepared, info)
    other = other_family(t, info)
    hashes = {r["hash_target"]: r["payload"] for r in rows}
    tables, checks = setter_abi(t, info["aliases"]+list(other), hashes)
    rules, trials = guess(t, p, prepared, info, rows, other, tables)
    require(len({tuple(v["destinations"]) for v in rules.values()}) > 1, "ordering agreement")
    signal = dict(caller_rows=rows, other=other, setters=tables, checks=checks, order=rules,
                  variants=len(trials), previous=sha(prepared), fields=len(info["placements"]),
                  rejected_states=reject_states(t, prepared, info, rows),
                  unresolved=info["relocations"], data={k: [a, sha(b)] for k, (a, b) in data.items()})
    return signal, prepared, data, trials


def verify(t, details):
    signal, prepared, data, trials = details
    target = t.body(A)
    previous = witness.compare(prepared, target, signal["unresolved"])
    require(previous["relocation_qualified"] and previous["raw_equal_bytes"] == 5568 and
            prepared == (ARCHIVE/"placed.bin").read_bytes(), "old 67-field placement")
    for _, (pc, raw) in data.items():
        require(raw == t.read(pc, len(raw)), "old data projection")
    placements = tuple(places(t, A)[r["offset"]] for r in signal["unresolved"])
    require(placements in trials and trials[placements] == target, "setter bounds failed")
    rejected = {}
    for rule, values in signal["order"].items():
        guess = tuple(values["destinations"])
        attempt = trials[guess]
        require(guess != placements and target != attempt, "an ordering rule needs reassessment")
        rejected[rule] = dict(correct_fields=sum(x == y for x, y in zip(guess, placements)),
                              diff=[i for i, (x, y) in enumerate(zip(attempt, target)) if x != y])
    return dict(previous=previous, actual_after_prediction=placements, rejected=rejected,
                sha256=sha(target), variants=len(trials), status="retain five open setter fields")
