#!/usr/bin/env python3
"""Compare every rebuilt copy of hl_hf_probe::slack_alert::post's poll with node 115 0x15a0890..0x15a12d4.

Prints, per copy: size, instruction counts, normalized mnemonic diff lines (difflib, operands with
addresses, rip displacements and symbol names masked) and the number of _Unwind_Resume call sites.
Usage: compare.py REBUILT_BINARY NODE_BINARY [N]  (N: also print the first N diff lines of the best copy)
"""
import difflib, re, subprocess, sys

START, END = 0x15A0890, 0x15A12D4


def dis(path, s, e):
    o = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '-M', 'intel',
                        '--start-address=%#x' % s, '--stop-address=%#x' % e, path],
                       capture_output=True, text=True, check=True).stdout
    out, resumes = [], 0
    for line in o.splitlines():
        m = re.match(r'\s*[0-9a-f]+:\s+(.*)', line)
        if not m:
            continue
        if 'Unwind_Resume' in line:
            resumes += 1
        ins = m.group(1).split('#')[0].strip()
        ins = re.sub(r'<[^>]*>', '', ins)
        ins = re.sub(r'\b[0-9a-f]{5,}\b', 'A', ins)
        ins = re.sub(r'rip\+0x[0-9a-f]+', 'rip+X', ins)
        out.append(ins.strip())
    return out, resumes


def main():
    rebuilt, node = sys.argv[1], sys.argv[2]
    show = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    t, tres = dis(node, START, END)
    print('node 0x15a0890: %d B, %d insns, %d _Unwind_Resume' % (END - START, len(t), tres))
    nm = subprocess.run(['nm', '-S', rebuilt], capture_output=True, text=True, check=True).stdout
    best = None
    for line in nm.splitlines():
        parts = line.split()
        if len(parts) == 4 and 'slack_alert4post' in parts[3]:
            a, n = int(parts[0], 16), int(parts[1], 16)
            m, mres = dis(rebuilt, a, a + n)
            d = [x for x in difflib.unified_diff(t, m, lineterm='', n=0)
                 if not x.startswith(('---', '+++', '@@'))]
            print('rebuilt copy %#x: %d B, %d insns, %d _Unwind_Resume, diff lines %d' % (a, n, len(m), mres, len(d)))
            if best is None or len(d) < len(best):
                best = d
    if best is None:
        sys.exit('no slack_alert::post poll in ' + rebuilt)
    print('best copy: diff lines %d' % len(best))
    if show:
        print('\n'.join(best[:show]))


if __name__ == '__main__':
    main()
