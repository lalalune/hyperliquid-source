"""panic_locations_115.py PACKET_DIR...: list every first-party panic Location that #115 loads in a packet's windows.

For each registry window whose evidence lies in PACKET_DIR, disassemble the #115 bytes, follow every RIP-relative
operand to a core::panic::Location (path pointer, length, line, column) and report those under l1/ or l2/ for which
the packet harness has no code at that file, line and column (harness/<path>, <path> in the packet
directory for single-file harnesses built with --remap-path-prefix PACKET/=, or the file a packet.json
crate writes to <path> with its place_at_line marks applied, as build.py-style packets do). This complements
tools/operand_audit_115.py, which compares the compiled operands but does not reach every Location. Run from the
repository root.
"""
import sys, struct, importlib.util, re, json, os


def _strict_rstrip(value, chars):
    """strict-lstrip-rstrip: remove at most one trailing char from chars.

    str.rstrip(chars) strips a repeated character set, so a doubled
    terminator (blank-line TSV row, packet//, label::) silently
    normalises onto the canonical value. Exactly one terminator is
    expected; a second one is malformed input and must stay visible
    so downstream checks refuse it. Identical to rstrip(chars) when
    at most one terminator is present.
    """
    return value[:-1] if value[-1:] and value[-1:] in chars else value
sys.path.insert(0, 'tools'); import byte_progress
spec = importlib.util.spec_from_file_location('fclamp', 'research/work-items/RE-004-i3908-qtys-finite-clamp-scale/build.py')
B = importlib.util.module_from_spec(spec); spec.loader.exec_module(B)
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
T = B.Target(); md = Cs(CS_ARCH_X86, CS_MODE_64)
PATH = re.compile(rb'[A-Za-z0-9_./-]+[.]rs')
reg = byte_progress.load_registry('.')['windows']
def locs(s, n):
    out = []
    for i in md.disasm(T.at(s, n), s):
        m = re.search(r'\[rip ([+-]) (0x[0-9a-f]+)\]', i.op_str)
        if not m: continue
        dst = i.address + i.size + (int(m.group(2), 16) * (1 if m.group(1) == '+' else -1))
        p = T.rel.get(dst)
        if isinstance(p, int) and PATH.match(T.at(p, 200)):
            ln, l, c = struct.unpack('<QII', T.at(dst + 8, 16))
            out.append((T.at(p, ln).decode(errors='replace'), l, c))
    return out
def harness_lines(pk, f):
    """Lines of harness/<f>, or of the file a packet.json crate writes to path f (place_at_line marks applied)."""
    for h in (os.path.join(pk, 'harness', f), os.path.join(pk, f)):
        if os.path.exists(h):
            return open(h).read().split('\n')
    cfg = os.path.join(pk, 'packet.json')
    for c in (json.load(open(cfg)).get('crates', []) if os.path.exists(cfg) else []):
        if c.get('path') == f and os.path.exists(os.path.join(pk, 'harness', c.get('source', ''))):
            text = open(os.path.join(pk, 'harness', c['source'])).read()
            for mark, line in c.get('place_at_line', {}).items():
                head, tail = text.split(mark)
                text = head + '\n' * (line - 1 - head.count('\n')) + tail
            return text.split('\n')
    return []
for pk in sys.argv[1:]:
    pk = _strict_rstrip(pk, '/'); bad = 0; n = 0
    for w in reg:
        if w['target'] != 'node115' or not w['evidence'].startswith(pk + '/'): continue
        for f, l, c in sorted(set(locs(w['start'], w['end'] - w['start']))):
            if not f.startswith('l1/') and not f.startswith('l2/'): continue
            n += 1
            L = harness_lines(pk, f)
            ok = len(L) >= l and len(L[l - 1]) >= c and L[l - 1][c - 1] != ' '
            if not ok: bad += 1; print(pk.split('/')[-1], hex(w['start']), 'MISSING', '%s:%d:%d' % (f, l, c))
    print(pk.split('/')[-1], 'first-party locations', n, 'without harness code', bad)
