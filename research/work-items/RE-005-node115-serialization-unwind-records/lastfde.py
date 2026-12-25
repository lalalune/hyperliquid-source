#!/usr/bin/env python3
"""Control for the 22 'padding' unwind rows: the extra DW_CFA_nop bytes come from object position (RE-005, #3929).

  lastfde.py    build two one-unit crates with the installed rustc and check the rule below

One function, keep, is compiled twice with the same flags: alone (its FDE is the last one in .eh_frame) and
followed by one more function (its FDE is not last). The check passes when:
  - the code bytes of keep are equal in both objects;
  - every unwind field of keep except the call frame program is equal;
  - the program of the last-FDE build is the other program plus exactly four DW_CFA_nop bytes, which
    unwind_compare_115.trimmed() removes;
  - in both objects every FDE but the last ends 4-aligned in .eh_frame, and the last FDE ends 8-aligned.
Only the installed rustc is run; node #115 is not read or executed.
"""
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uc  # noqa: E402

KEEP = ('extern "C" ' + chr(123) + ' fn ext(x: u64) -> u64; ' + chr(125) + '\n'
        'pub fn keep(a0: u64) -> u64 ' + chr(123) + ' unsafe ' + chr(123) + ' let x0 = ext(a0); x0 * a0 '
        + chr(125) + ' ' + chr(125) + '\n')
AFTER = ('pub fn zz_after(a: u64) -> u64 ' + chr(123) + ' unsafe ' + chr(123) + ' ext(a) + 1 ' + chr(125)
         + ' ' + chr(125) + '\n')
FLAGS = ['--crate-type=lib', '-O', '-C', 'codegen-units=1', '--emit=obj']


def build(tmp, name, src):
    rs = tmp / (name + '.rs')
    rs.write_text(src)
    subprocess.run(['rustc'] + FLAGS + ['-o', str(tmp / (name + '.o')), str(rs)], check=True)
    return uc.Object((tmp / (name + '.o')).read_bytes())


def ends(obj):
    """In-section end offset of every FDE of the object, in .eh_frame order."""
    for i in range(len(obj.sh)):
        if obj.section_name(i) == '.eh_frame' and obj.sh[i][5]:
            data, pos, out = obj.section(i), 0, []
            while pos + 4 <= len(data):
                length = struct.unpack_from('<I', data, pos)[0]
                if not length:
                    break
                if struct.unpack_from('<I', data, pos + 4)[0]:
                    out.append(pos + 4 + length)
                pos += 4 + length
            return out
    return []


def keep(obj):
    for names, shndx, offset, size in obj.functions():
        if any('4keep' in n for n in names):
            return obj.body(shndx, offset, size)[0], obj.frame(shndx, offset)
    raise SystemExit('keep not found')


def main():
    version = subprocess.run(['rustc', '--version'], capture_output=True, text=True, check=True).stdout.strip()
    print(version)
    print('flags: ' + ' '.join(FLAGS))
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        alone, followed = build(tmp, 'alone', KEEP), build(tmp, 'followed', KEEP + AFTER)
        (code_a, fa), (code_b, fb) = keep(alone), keep(followed)
        ok = True
        for name, obj in (('alone', alone), ('followed', followed)):
            e = ends(obj)
            rule = all(x % 4 == 0 for x in e[:-1]) and e[-1] % 8 == 0
            print('%s: %d FDEs, ends %s; non-last 4-aligned and last 8-aligned: %s'
                  % (name, len(e), ' '.join(hex(x) for x in e), rule))
            ok = ok and rule
        same_code = code_a == code_b
        diff = uc.differences(fa, fb)
        nops = len(fa['cfa']) - len(fb['cfa'])
        trimmed = uc.trimmed(fa['cfa']) == fb['cfa'] and uc.trimmed(fb['cfa']) == fb['cfa']
        print('keep code bytes equal: %s (%d B)' % (same_code, len(code_a)))
        print('keep unwind fields that differ: %s' % (', '.join(diff) or 'none'))
        print('keep program: last-FDE build %d B, followed build %d B, difference %d B, trimmed equal: %s'
              % (len(fa['cfa']), len(fb['cfa']), nops, trimmed))
        print('last-FDE program tail: %s' % fa['cfa'][-4:].hex())
        ok = ok and same_code and diff == ['cfa'] and nops == 4 and trimmed
        print('control: %s' % ('the four extra DW_CFA_nop bytes follow from being last in the object'
                               if ok else 'FAILED'))
        return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
