"""Post-prediction sensitivity of terminal cleanup order in the 256 peer clones."""
from collections import Counter
import struct

import capstone as cs
from capstone.x86_const import X86_REG_RIP

from collect import check, encode, sha
from hide import START


def survey(t, dis, groups):
    sizes = {}
    for a, fd in t.fdes.items():
        if a not in START.values():
            sizes.setdefault(fd["end"]-a, []).append(a)

    def body(a):
        return t.body(a, t.fdes[a]["end"]-a)

    def calls(a):
        stream = list(dis.disasm(body(a), a))
        check(sum(i.size for i in stream) == len(body(a)), "complete peer")
        out = []
        for i in stream:
            if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
                d = i.operands[0].imm
                if d in t.fdes and d != a:
                    out.append((i.address, d))
        return out

    def normalized(a):
        words = []
        data = bytearray(body(a))
        for i in dis.disasm(bytes(data), a):
            for op in i.operands:
                if op.type == cs.CS_OP_MEM and op.mem.base == X86_REG_RIP:
                    at, width = i.disp_offset, i.disp_size
                elif op.type == cs.CS_OP_IMM and (i.group(cs.CS_GRP_CALL) or i.group(cs.CS_GRP_JUMP)) \
                        and not a < op.imm < a+len(data):
                    at, width = i.imm_offset, i.imm_size
                else:
                    continue
                if width == 4:
                    words.append(i.address-a+at)
        return words

    def transform(data, a, words):
        for off in words:
            struct.pack_into("<I", data, off, (struct.unpack_from("<I", data, off)[0]+a) & 0xffffffff)
        return data

    cache = {}

    def parallels(a):
        if a not in cache:
            words = normalized(a)
            n = len(body(a))
            prefix = body(a)[:words[0] if words else n]
            wanted = transform(bytearray(body(a)), a, words)
            found = [q for q in sizes[n] if t.body(q, len(prefix)) == prefix
                     and transform(bytearray(body(q)), q, words) == wanted and normalized(q) == words]
            for q in found:
                cache[q] = found
        return cache[a]

    rows = []
    for a in sorted(int(s, 16) for region in groups["groups"].values() for s in region["roots"]):
        edges = calls(a)
        selected = edges[-1][1]
        uses = [pc for pc, d in edges if d == selected]
        check(len(uses) == 2, "two cleanup calls")
        options = parallels(selected)
        # This descriptive grouping uses the child's observed body as the key.
        # It cannot identify a family for a new subject.
        repeated = []
        if len(options) == 2:
            left, right = options
            repeated = sorted(d for d, count in Counter(d for _, d in calls(selected)).items()
                              if count == 2 and left < d < a < right)
        rows.append([a, len(body(a)), uses, selected, len(body(selected)), options, repeated])
    pairs = [v for v in rows if len(v[5]) == 2]
    reverse = [v for v in pairs if v[3] != v[5][0]]
    calls_twice = [v for v in pairs if v[6]]
    check(len(rows) == 256 and len(pairs) == 139 and len(reverse) == 1 and
          not reverse[0][6] and len(calls_twice) == 70, "disagreement census")
    multi = [v for v in rows if len(v[5]) > 2 and v[3] != v[5][0]]
    print("survey", len(rows), "two copies", len(pairs), "earlier", len(pairs)-len(reverse),
          "repeated intervening target", len(calls_twice), "multiple-copy exceptions", len(multi))
    return dict(schema=["caller", "length", "sites", "actual", "child_size", "family", "repeated_between"],
                rows_sha256=sha(encode(rows)), peers=len(rows), pairs=len(pairs), counterexample=reverse,
                two_calls=len(calls_twice), distinct_pairs=len({tuple(v[5]) for v in calls_twice}),
                multiple_exceptions=len(multi), pairs_examined=pairs)
