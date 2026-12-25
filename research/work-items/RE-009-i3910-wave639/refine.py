"""Distinguish the normal and extension readers. Preserve U256 overload ambiguity."""
from collections import Counter
from struct import pack_into

from inputs import FIXED, UINT, ROOTS, frame, sha
from predict import one, place
from unwind_compare_115 import require

MASKED = {UINT: (454, 1655)}


def standard_array(s, links):
    # The callback at FIXED +421 is a length-counted sequence. The outer
    # extension sentinel builds a distinct input that also includes a state.
    extension = links[FIXED][421]
    binary = links[FIXED][1476]
    closure = s.refs(binary)[277][1]
    widths = [q for q in s.analogs(closure) if s.refs(q) == s.refs(closure)]
    require(len(widths) == 2 and all(frame(s.t, q) == frame(s.t, closure) for q in widths),
            '32-byte length closures')
    def instructions(blob):
        return {i.address: (i.mnemonic, i.op_str) for i in s.md.disasm(blob, 0)}
    caller = instructions(bytes.fromhex(s.compiled[FIXED]['raw']))
    extra = instructions(s.raw(0x2f71f60))
    ext = instructions(s.raw(extension))
    require([caller[k] for k in (401, 406, 410, 415)] == [
            ('mov', 'qword ptr [rsp + 0x50], rsi'), ('mov', 'dword ptr [rsp + 0x58], ebx'),
            ('lea', 'rdi, [rsp + 0x28]'), ('lea', 'rsi, [rsp + 0x50]')], 'counted input')
    require(extra[512] == ('mov', 'byte ptr [rsp + 0x5c], 0') and
            ext[14] == ('movups', 'xmm0, xmmword ptr [rsi]') and
            ext[17] == ('movaps', 'xmmword ptr [rsp + 0x20], xmm0') and
            ext[48] == ('cmp', 'byte ptr [rsp + 0x2c], 2'), 'extension flag')
    child = s.child(FIXED, 421)
    cargo = [sym for _, kind, _, sym in child['fields'] if kind == 9 and 'any_num' in sym]
    require(len(cargo) == 2 and len(set(cargo)) == 1, 'counted compiler reader')
    prototype = instructions(bytes.fromhex(child['unlinked']))
    require(prototype[34] == ('mov', 'eax, dword ptr [rsi + 8]') and
            prototype[37] == ('mov', 'r14, qword ptr [rsi]') and
            prototype[231] == ('cmp', 'r12, 0x20') and prototype[609] == ('mov', 'esi, 0x21'),
            'compiler 32 and 33')
    replicas = [s.refs(q)[421][1] for q in s.peers(FIXED)]
    numeric = one((s.refs(q)[58][1] for q in replicas), 'replica any_num')
    require(numeric in s.rel and s.rel[numeric] in s.fd, 'any_num GOT')
    def fingerprint(q, short, errors):
        insns = instructions(s.raw(q))
        roles = Counter((op, v) for op, v in s.refs(q).values())
        return dict(start=hex(q), size=s.fd[q],
                    pointer_count=(insns.get(35) == prototype[34] and insns.get(38) == prototype[37]),
                    limit=prototype[231] in insns.values(), excess=prototype[609] in insns.values(),
                    any_num=(roles['mov', numeric] == roles['call', numeric] == 1),
                    short_reads=roles['lea', short] == 2,
                    error_calls=sum(roles['call', value] for value in errors) == 2)
    controls = []
    for peer, q in zip(s.peers(FIXED), replicas):
        errors = {v for v in s.calls(q) if v in s.analogs(closure) and
                  s.refs(v)[18][1] == s.refs(closure)[18][1]}
        require(len(errors) == 1, 'replica 32-byte error formatter')
        example = fingerprint(q, s.refs(peer)[918][1], errors)
        require(all(example.values()), 'replica array signature')
        controls.append(example)
    users = s.scan(set(widths))
    candidates = sorted({q for rows in users.values() for q, _ in rows})
    records = [fingerprint(q, links[FIXED][918], widths) for q in candidates]
    selected = one((q for q, r in zip(candidates, records) if all(r.values())), 'counted array')
    require(extension != selected and extension in candidates and binary in candidates,
            'extension and binary not selected')
    return selected, dict(aliases=list(map(hex, widths)), compiler_any_num=cargo[0], slot=hex(numeric),
                          reader=hex(s.rel[numeric]), eligible=records, peers=controls,
                          rejected=hex(extension), selected=hex(selected))


def refine(s, plan):
    links = {a: {x['offset']: int(x['destination'], 16) for x in plan['placements'][hex(a)]['assigned']}
             for a in ROOTS}
    selected, record = standard_array(s, links)
    links[FIXED][421] = selected
    x, y = [links[UINT][k] for k in MASKED[UINT]]
    require(x != y and s.refs(x) == s.refs(y) and frame(s.t, x) == frame(s.t, y)
            and x in s.analogs(y), 'equivalent sequence overloads')
    require(not s.scan({x, y}) and not s.scan({x, y}, rip=True)
            and not {x, y}.intersection(s.rel.values()), 'unexamined sequence cross-reference')
    both = dict(candidates=list(map(hex, (x, y))), refs={str(k): [op, hex(q)]
                                                        for k, (op, q) in s.refs(x).items()},
                frame=frame(s.t, x), instruction_holes=list(MASKED[UINT]))
    out = {}
    revised = {}
    for a in ROOTS:
        body, assigned = place(s.compiled[a], a, links[a])
        raw = bytearray(body)
        for k in MASKED.get(a, []):
            pack_into('<i', raw, k, 0)
        out[a] = bytes(raw)
        revised[hex(a)] = dict(assigned=[item for item in assigned
                                         if item['offset'] not in MASKED.get(a, [])],
                               withheld=list(MASKED.get(a, [])), sha256=sha(raw))
    return out, dict(ordinary_array=record, equivalent_pair=both, revised=revised)
