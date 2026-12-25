"""Functions of ELF objects that equal #115 outside their relocation fields, with what each field names."""
import hashlib
from pathlib import Path
import struct
import sys

ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'research/byte-windows.json').is_file())
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'research/work-items/RE-002-node115-data-objects')]
import objects  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402


def constant(o, sym, add):
    """The bytes that a data operand reads and, for each pointer in them, the text it points to or the name of its target."""
    _, _, sh, value, size = o.syms[sym]
    if not 0 < sh < len(o.sh) or o.sh[sh][2] & 4 or o.sh[sh][1] == 8:
        return None
    at, data = value + add, o.section(sh)
    size = min(size - add if size else len(data) - at, 128)
    if at < 0 or size <= 0:
        return None
    pointers = []
    for x, (kind, q, a) in sorted(o.relocations(sh).items()):
        if at <= x < at + size and kind == 1:
            m = o.syms[q]
            plain = 0 < m[2] < len(o.sh) and not o.sh[m[2]][2] & 4 and o.sh[m[2]][1] != 8
            n = struct.unpack_from('<Q', data, x + 8)[0] if x + 16 <= len(data) else 0
            text = o.section(m[2])[m[3] + a:m[3] + a + n] if plain and n < 300 else b''
            pointers.append([x - at, text.decode('utf-8', 'replace') if text else '', '' if text else o.text(m[0])])
    return [data[at:at + size].hex(), pointers]


def functions(paths, wanted):
    """One record for each (function of #115, distinct compiled function) of equal code."""
    paths = list(paths)
    image, by, seen, out = uc.Image((ROOT / uc.TARGET).read_bytes(), uc.TARGET_NAMES), {}, set(), {}
    for a in wanted:
        by.setdefault(image.fdes[a]['end'] - a, []).append(a)
    for path in paths:
        for _, data in objects.archive(path):
            key = hashlib.sha256(data).hexdigest()
            if data[:6] != b'\x7fELF\x02\x01' or data[16:20] != b'\x01\0\x3e\0' or key in seen:
                continue
            seen.add(key)
            o = uc.Object(data)
            for names, sec, at, n in o.functions():
                if n not in by:
                    continue
                body, fields = o.body(sec, at, n)
                for a in by[n]:
                    if not uc.same_code(body, fields, image.body(a, n)):
                        continue
                    rows = []
                    for x, (kind, q, add) in sorted(o.relocations(sec).items()):
                        if at <= x < at + n:
                            s = o.syms[q]
                            name = o.text(s[0]) or (o.section_name(s[2]) if 0 < s[2] < len(o.sh) else '')
                            rows.append([x - at, kind, name, add, constant(o, q, add + 4) if kind in (2, 9, 42) else None])
                    f, t = o.frame(sec, at), image.frame(a)
                    row = dict(start=hex(a), size=n, symbol=names[0], object=key, unwind=['no record'] if f is None else uc.differences(f, t),
                               record=f and ur.frame_digest(f), body=body.hex(), relocations=rows)
                    if row['unwind'] == ['cfa']:
                        row['cfa'] = bytes(f['cfa']).hex()
                    old = out.get(a)
                    if old is None or len(row['unwind']) < len(old['unwind']):
                        out[a] = row
    # a constant that another codegen unit of the same build holds
    missing = {}
    for row in out.values():
        for x in row['relocations']:
            if x[1] in (2, 9, 42) and x[4] is None and x[2].startswith('anon.'):
                missing.setdefault(x[2], []).append(x)
    for path in paths if missing else ():
        for _, data in objects.archive(path):
            if data[:6] == b'\x7fELF\x02\x01' and data[16:20] == b'\x01\0\x3e\0':
                o = uc.Object(data)
                for q, s in enumerate(o.syms):
                    if s[2] and o.text(s[0]) in missing:
                        for x in missing[o.text(s[0])]:
                            x[4] = constant(o, q, x[3] + 4)
    return [out[a] for a in sorted(out)]


def verdict(row, frame):
    """'equal', or 'padding' where the compiled record only has other DW_CFA_nop bytes at its end; anything else is refused."""
    if row['unwind'] == [] and row['record'] == ur.frame_digest(frame):
        return 'equal'
    if row['unwind'] == ['cfa']:
        cfa = bytes.fromhex(row['cfa'])
        if cfa != frame['cfa'] and cfa.rstrip(b'\0') == bytes(frame['cfa']).rstrip(b'\0') and row['record'] == ur.frame_digest({**frame, 'cfa': cfa}):
            return 'padding'
    raise ValueError('%s: unwind record differs' % row['start'])


def files(folder):
    """The object files of a build below `folder`."""
    for p in sorted(Path(folder).rglob('*')):
        if p.is_file() and not p.is_symlink() and p.stat().st_size > 64 and p.open('rb').read(4) in (b'\x7fELF', b'!<ar'):
            yield p
