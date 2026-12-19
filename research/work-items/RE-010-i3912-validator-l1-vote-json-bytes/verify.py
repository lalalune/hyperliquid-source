#!/usr/bin/env python3
"""RE-010 #3912: JSON text of the three #115 ValidatorL1VoteAction serde_json serializers, interpreted.

0x50cee10, 0x50d20a0 and 0x46d1dd0 are `<ValidatorL1VoteAction as Serialize>::serialize` for a `TaggedSerializer`
(tag "type", variant "validatorL1Vote") over a serde_json `Serializer`. Each has one caller, an `Action` serializer arm:
0x4d81e00+0x17ee, 0x4d89700+0x27ee and 0x36aef70+0x17ee. This script reads the pinned ELF as data and interprets each
copy with tools/x86_115.py on the 138 ValidatorL1VoteAction values that
RE-010-i3912-validator-l1-vote-rmp-bytes ran through the four rmp-serde copies (its verify.py is loaded unchanged for
the values, the heap and the allocator hooks). The binary is never executed.

Checks per run: the result is Ok (rax = 0), every block the run allocates except the output buffer is freed with its
exact size, no payload block is freed, and the text is valid UTF-8. The two indented copies must write the same text,
and the compact copy must write that text without the formatting whitespace. Each text must equal `transcode()` of the
bytes the rmp-serde copies wrote for the same value with the struct-map flag set (the `named` rows of that packet's
vectors.tsv): a MessagePack value rendered with serde_json 1.0.154's escaping and formatter rules.

    python3 verify.py --write    # regenerate vectors.tsv
    python3 verify.py            # recompute, compare with vectors.tsv, run the controls
"""
from __future__ import annotations

import argparse
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402

RMP = HERE.parent / 'RE-010-i3912-validator-l1-vote-rmp-bytes'
VECTORS = HERE / 'vectors.tsv'


def load_rmp():
    saved = sys.modules.pop('verify', None)
    try:
        spec = importlib.util.spec_from_file_location('re010_vl1_rmp', RMP / 'verify.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop('verify', None)
        if saved is not None:
            sys.modules['verify'] = saved
    return module


R = load_rmp()
Fail, need, text = R.Fail, R.need, R.text
H = X.HEAP_BASE
TAGGED, SER, VEC, VALUE = R.TAGGED, R.SER, R.VEC, R.VALUE
INDENT = H + 0x380

# copy -> (caller FDE, call offset, formatter). The callers pass the payload (`Action`+8) in rdi and the
# TaggedSerializer on their stack in rsi; the result `Result<(), serde_json::Error>` comes back in rax (0 = Ok).
COPIES = {
    0x50cee10: (0x4d81e00, 0x17ee, 'pretty'),
    0x50d20a0: (0x4d89700, 0x17ee, 'compact'),
    0x46d1dd0: (0x36aef70, 0x17ee, 'pretty'),
}
SIZES = {0x50cee10: 5483, 0x50d20a0: 5115, 0x46d1dd0: 5480}
# Arm D (entry 0) of each copy opens the tagged map. The indented copies check `current_indent` (+0x18) against
# usize::MAX, increment it and clear `has_value` (+0x20) before writing '{'; the compact copy writes '{' at once.
#   0x50cee10+0x49  mov r15,[rsi+0x40]; mov rax,[r15+0x18]; cmp rax,-1
#   0x46d1dd0+0x49  the same
#   0x50d20a0+0x49  mov r15,[rsi+0x40]; mov r14,[r15]; mov rax,[r14+0x10]
HEADS = {
    0x50cee10: (0x49, '4c8b7e40' '498b4718' '4883f8ff'),
    0x46d1dd0: (0x49, '4c8b7e40' '498b4718' '4883f8ff'),
    0x50d20a0: (0x49, '4c8b7e40' '4d8b37' '498b4610'),
}


def check_heads(img):
    for copy, (at, code) in HEADS.items():
        need(text(img, copy + at, len(code) // 2).hex() == code, 'arm D head of %#x' % copy)
        start, end = img.exact_fde(copy)
        need(end - start == SIZES[copy], 'FDE size of %#x: %d' % (copy, end - start))


def tagged_fields(img, caller, call):
    """The four &str the caller stores at [rsp], [rsp+0x10], [rsp+0x20], [rsp+0x30] before `call`.

    Pattern: `lea rax, [rip+d]` (48 8d 05 d32), then `mov [rsp], rax` (48 89 04 24) or `mov [rsp+o], rax`
    (48 89 44 24 o), then `mov qword [rsp+o+8], imm32` (48 c7 44 24 o+8 imm32)."""
    at = caller + call - 0x60
    code = text(img, at, 0x60)
    found, pending, i = {}, None, 0
    while i < len(code) - 4:
        if code[i:i + 3] == b'\x48\x8d\x05':
            pending = at + i + 7 + struct.unpack_from('<i', code, i + 3)[0]
            i += 7
        elif code[i:i + 4] == b'\x48\x89\x04\x24' and pending is not None:
            found[0], pending = [pending, None], None
            i += 4
        elif code[i:i + 4] == b'\x48\x89\x44\x24' and pending is not None:
            found[code[i + 4]], pending = [pending, None], None
            i += 5
        elif code[i:i + 4] == b'\x48\xc7\x44\x24' and code[i + 4] - 8 in found:
            found[code[i + 4] - 8][1] = struct.unpack_from('<i', code, i + 5)[0]
            i += 9
        else:
            i += 1
    return {o: (a, n) for o, (a, n) in found.items() if n is not None}


def tagged_strings(img, copy):
    caller, call, _ = COPIES[copy]
    site = caller + call
    need(img.fde(site)[0] == caller, 'caller FDE of %#x' % site)
    need(text(img, site, 1) == b'\xe8', 'no call at %#x' % site)
    need(site + 5 + struct.unpack('<i', text(img, site + 1, 4))[0] == copy, 'call target')
    fields = tagged_fields(img, caller, call)
    need(len(fields) == 4, 'TaggedSerializer fields %r' % fields)
    base = min(fields)
    need(sorted(o - base for o in fields) == [0, 0x10, 0x20, 0x30], 'field offsets %r' % fields)
    strings = [text(img, *fields[base + k]) for k in (0, 0x10, 0x20, 0x30)]
    need(strings == [b'Action', b'ValidatorL1Vote', b'type', b'validatorL1Vote'], 'strings %r' % strings)
    # `add rdi, 8` (payload) and `mov rsi, rsp` (the TaggedSerializer) before the call.
    need(text(img, site - 3, 3).hex() == '4889e6', 'rsi = TaggedSerializer at %#x' % site)
    return [fields[base + k] for k in (0, 0x10, 0x20, 0x30)]


class Run(R.Run):
    def __init__(self, img, copy, indent=b'  ', patches=None):
        self.m, self.heap = R.machine(img, patches)
        self.img, self.copy, self.indent = img, copy, indent
        self.formatter = COPIES[copy][2]

    def go(self, vote, strings):
        """serde_json `Serializer<&mut Vec<u8>, F>`: writer at +0; PrettyFormatter `indent: &[u8]` at +8/+0x10,
        `current_indent` +0x18, `has_value` +0x20 (CompactFormatter has no state)."""
        mem = self.m.memory
        self.value(vote)
        payload = dict(self.heap.live)
        for k, (a, n) in enumerate(strings):
            mem.write(TAGGED + 0x10 * k, 8, a)
            mem.write(TAGGED + 0x10 * k + 8, 8, n)
        mem.write(TAGGED + 0x40, 8, SER)
        mem.put_bytes(SER, b'\0' * 0x40)
        mem.put_bytes(VEC, struct.pack('<3Q', 0, 1, 0))
        mem.write(SER, 8, VEC)
        if self.formatter == 'pretty':
            mem.put_bytes(INDENT, self.indent)
            mem.write(SER + 8, 8, INDENT)
            mem.write(SER + 0x10, 8, len(self.indent))
        self.m.run(self.copy, {X.RDI: VALUE, X.RSI: TAGGED})
        result = self.m.regs[X.RAX]
        need(result == 0, 'result %#x' % result)
        if self.formatter == 'pretty':
            need(mem.read(SER + 0x18, 8) == 0, 'current_indent not restored')
        cap, ptr, size = struct.unpack('<3Q', mem.bytes_at(VEC, 24))
        body = mem.bytes_at(ptr, size) if size else b''
        need(all(self.heap.live.get(a) == s for a, s in payload.items()), 'payload block freed')
        rest = {a: s for a, s in self.heap.live.items() if a not in payload}
        need(rest == ({ptr: cap} if cap else {}), 'blocks left live: %s' % {hex(a): s for a, s in rest.items()})
        body.decode('utf-8')
        return body


# --- MessagePack -> serde_json text -------------------------------------------------------------------------------

def unpack(data, i=0):
    """One MessagePack value at data[i:]: (value, next index). Maps are lists of pairs (order kept)."""
    b = data[i]
    i += 1
    if b <= 0x7F:
        return b, i
    if 0x80 <= b <= 0x8F:
        return unpack_map(data, i, b & 0xF)
    if 0x90 <= b <= 0x9F:
        return unpack_array(data, i, b & 0xF)
    if 0xA0 <= b <= 0xBF:
        n = b & 0x1F
        return data[i:i + n].decode('utf-8'), i + n
    if b >= 0xE0:
        return b - 0x100, i
    if b == 0xC0:
        return None, i
    if b in (0xC2, 0xC3):
        return b == 0xC3, i
    if b in (0xCC, 0xCD, 0xCE, 0xCF):
        w = {0xCC: 1, 0xCD: 2, 0xCE: 4, 0xCF: 8}[b]
        return int.from_bytes(data[i:i + w], 'big'), i + w
    if b in (0xD0, 0xD1, 0xD2, 0xD3):
        w = {0xD0: 1, 0xD1: 2, 0xD2: 4, 0xD3: 8}[b]
        return int.from_bytes(data[i:i + w], 'big', signed=True), i + w
    if b in (0xD9, 0xDA, 0xDB):
        w = {0xD9: 1, 0xDA: 2, 0xDB: 4}[b]
        n = int.from_bytes(data[i:i + w], 'big')
        return data[i + w:i + w + n].decode('utf-8'), i + w + n
    if b in (0xDC, 0xDD):
        w = 2 if b == 0xDC else 4
        return unpack_array(data, i + w, int.from_bytes(data[i:i + w], 'big'))
    if b in (0xDE, 0xDF):
        w = 2 if b == 0xDE else 4
        return unpack_map(data, i + w, int.from_bytes(data[i:i + w], 'big'))
    raise Fail('MessagePack marker %#x not expected here' % b)


def unpack_array(data, i, n):
    out = []
    for _ in range(n):
        v, i = unpack(data, i)
        out.append(v)
    return out, i


def unpack_map(data, i, n):
    out = []
    for _ in range(n):
        k, i = unpack(data, i)
        v, i = unpack(data, i)
        out.append((k, v))
    return ('map', out), i


ESCAPE = {0x22: '\\"', 0x5C: '\\\\', 0x08: '\\b', 0x0C: '\\f', 0x0A: '\\n', 0x0D: '\\r', 0x09: '\\t'}


def quote(s):
    """serde_json format_escaped_str: '"' and '\\' and the C0 controls are escaped, \\u00xx in lower-case hex."""
    return '"' + ''.join(ESCAPE.get(ord(c), '\\u%04x' % ord(c) if ord(c) < 0x20 else c) for c in s) + '"'


def key(k):
    """serde_json MapKeySerializer: strings as they are, integers quoted."""
    if isinstance(k, str):
        return quote(k)
    if isinstance(k, int) and not isinstance(k, bool):
        return '"%d"' % k
    raise Fail('map key %r' % (k,))


def render(v, pretty, depth=0, indent='  '):
    nl = (lambda d: '\n' + indent * d) if pretty else (lambda d: '')
    if v is None:
        return 'null'
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return quote(v)
    if isinstance(v, list):
        if not v:
            return '[]'
        return '[' + ','.join(nl(depth + 1) + render(x, pretty, depth + 1, indent) for x in v) + nl(depth) + ']'
    if isinstance(v, tuple) and v[0] == 'map':
        if not v[1]:
            return '{}'
        sep = ': ' if pretty else ':'
        return '{' + ','.join(nl(depth + 1) + key(k) + sep + render(x, pretty, depth + 1, indent)
                              for k, x in v[1]) + nl(depth) + '}'
    raise Fail('value %r' % (v,))


def transcode(msgpack: bytes, pretty: bool, indent='  ') -> str:
    value, end = unpack(msgpack)
    need(end == len(msgpack), 'trailing MessagePack bytes')
    return render(value, pretty, 0, indent)


def compact_of(pretty: str) -> str:
    """Drop the formatter whitespace of serde_json pretty text (outside strings: newlines, indentation, ': ')."""
    out, in_str, esc = [], False, False
    for c in pretty:
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == '\\':
                esc = True
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif c not in ' \n':
            out.append(c)
    return ''.join(out)


# --- vectors ------------------------------------------------------------------------------------------------------

def rmp_named():
    """(vote, a, b) -> named MessagePack bytes from the rmp packet's vectors.tsv (struct-map flag set)."""
    rows = {}
    for line in (RMP / 'vectors.tsv').read_text().splitlines()[1:]:
        r = line.split('\t')
        if r[1] == '1':
            rows[(r[0], r[2], r[3])] = unpacked(r[4])
    return rows


def unpacked(s: str) -> bytes:
    out, i = bytearray(), 0
    while i < len(s):
        if s[i] == '{':
            j = s.index('}', i)
            byte, count = s[i + 1:j].split('*')
            out += bytes([int(byte, 16)]) * int(count)
            i = j + 1
        else:
            out.append(int(s[i:i + 2], 16))
            i += 2
    return bytes(out)


# D strings that exercise serde_json's escape table (not in the rmp packet): quote, backslash, every escaped C0 form,
# DEL and '/' (not escaped), U+2028 and astral text (raw UTF-8).
ESCAPES = (b'"\\', bytes(range(0x20)), b'\x7f/', '\u2028\U0001f600\u00e9'.encode())


def d_msgpack(s: bytes) -> bytes:
    """{"type": "validatorL1Vote", "D": s} as rmp-serde writes it (fixmap 2, fixstr/str8 keys and value)."""
    head = bytes([0xA0 | len(s)]) if len(s) < 32 else b'\xd9' + bytes([len(s)])
    return bytes.fromhex('82a474797065af76616c696461746f724c31566f7465a144') + head + s


def generate(img, patches=None):
    outcomes, _ = R.load_outcomes()
    operations = [('O', outcomes, operation, case) for operation in range(13) for case in range(8)]
    named = rmp_named()
    for t in ESCAPES:
        named[('D',) + R.columns(('D', t))] = d_msgpack(t)
    rows, steps = [], 0
    for vote in R.votes() + [('D', t) for t in ESCAPES] + operations:
        seen = {}
        for copy in COPIES:
            run = Run(img, copy, patches=patches)
            seen[copy] = run.go(vote, tagged_strings(img, copy)).decode('utf-8')
            steps += run.m.steps
        pretty, compact = seen[0x50cee10], seen[0x50d20a0]
        need(seen[0x46d1dd0] == pretty, 'indented copies disagree on %s' % vote[0])
        need(compact_of(pretty) == compact, 'compact copy is not the indented text without whitespace (%s)' % vote[0])
        a, b = R.columns(vote)
        msgpack = named[(vote[0], a, b)]
        need(transcode(msgpack, True) == pretty, '%s %s %s: indented text differs from the rmp bytes' % (vote[0], a[:20], b[:20]))
        need(transcode(msgpack, False) == compact, '%s %s %s: compact text differs from the rmp bytes' % (vote[0], a[:20], b[:20]))
        rows.append((vote[0], a, b, R.packed(compact.encode()), R.packed(pretty.encode())))
    return rows, steps


HEADER = ('vote', 'a', 'b', 'compact_utf8', 'pretty_utf8')


def tsv(rows):
    return '\t'.join(HEADER) + '\n' + ''.join('\t'.join(map(str, r)) + '\n' for r in rows)


def controls(img, rows):
    results = []
    s = tagged_strings(img, 0x50cee10)
    # 1. The indent slice is read from Serializer+8/+0x10: a tab indent changes every line start.
    ref = Run(img, 0x50cee10).go(('E', 5, *R.addresses(1, 2, 3, 4)), s).decode()
    tab = Run(img, 0x50cee10, indent=b'\t').go(('E', 5, *R.addresses(1, 2, 3, 4)), s).decode()
    results.append(('0x50cee10 E with indent "\\t"', 'equals transcode(indent="\\t"): %s, differs from "  ": %s' % (
        tab == ref.replace('  ', '\t'), tab != ref)))
    # 2. The niche base of the variant selection (0x50cee24 movabs r14, 0x8000000000000000 -> ...01): D, Q, E move.
    patches = {0x50cee24 + 2: 0x01}
    moved = 0
    for vote in (('D', b'a'), ('Q', R.addr(1), 0), ('E', 300, *R.addresses(1, 2, 3, 4))):
        try:
            got = Run(img, 0x50cee10, patches=patches).go(vote, s)
        except (Fail, X.Halt, X.EvidenceError):  # a jump outside the table's targets counts as changed
            got = None
        moved += got != Run(img, 0x50cee10).go(vote, s)
    results.append(('0x50cee10 with niche base 0x8000000000000001 (D, Q, E)', '%d of 3 outputs changed' % moved))
    # 3. The JSON follows the struct form of the named rmp bytes: the E rows transcoded from the struct-map-clear bytes
    #    (5-element arrays) differ from every node text.
    clear = {}
    for line in (RMP / 'vectors.tsv').read_text().splitlines()[1:]:
        r = line.split('\t')
        if r[0] == 'E' and r[1] == '0':
            clear[(r[2], r[3])] = unpacked(r[4])
    texts = {(r[1], r[2]): unpacked(r[3]).decode() for r in rows if r[0] == 'E'}
    results.append(('E transcoded from the struct-map-clear rmp bytes', '%d of %d differ from the node text' % (
        sum(transcode(clear[k], False) != texts[k] for k in texts), len(texts))))
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    img = X.load_image()
    check_heads(img)
    for copy in COPIES:
        tagged_strings(img, copy)
    rows, steps = generate(img)
    data = tsv(rows)
    if args.write:
        VECTORS.write_text(data)
    need(VECTORS.read_text() == data, 'vectors.tsv differs from the recomputed text')
    print('%d values x %d copies: indented copies equal, compact = indented without whitespace, %d steps interpreted'
          % (len(rows), len(COPIES), steps))
    print('%d of %d values: compact and indented text equal the serde_json rendering of the named rmp-serde bytes'
          % (len(rows), len(rows)))
    results = controls(img, rows)
    for name, outcome in results:
        print('control:', name, '->', outcome)
    need(results[0][1] == 'equals transcode(indent="\\t"): True, differs from "  ": True', 'indent control')
    need(results[1][1] == '3 of 3 outputs changed', 'niche control')
    need(results[2][1] == '%d of %d differ from the node text' % (len(R.TOKENS), len(R.TOKENS)), 'struct-map control')
    print('OK')


if __name__ == '__main__':
    main()
