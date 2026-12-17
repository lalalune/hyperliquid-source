"""Static checks for the #115 block point reader 0x2698f40 (objdump only; nothing is executed). MIT."""
import re, subprocess, sys

BIN = 'artifacts/node/115/hl-node'


def dis(a, b):
    out = subprocess.run(['objdump', '-d', '-M', 'intel', '--no-show-raw-insn', '--start-address=%#x' % a,
                          '--stop-address=%#x' % b, BIN], capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        m = re.match(r'^\s*([0-9a-f]+):\t(.*)$', line)
        if m:
            rows.append((int(m.group(1), 16), re.sub(r'\s+', ' ', re.sub(r'[#<].*', '', m.group(2))).strip()))
    return rows


def check(cond, what):
    print(('ok   ' if cond else 'FAIL ') + what)
    return cond


def main():
    point = dis(0x2698F40, 0x26990CA)
    text = [i for _, i in point]
    at = dict(point)
    ok = True
    ok &= check(at.get(0x2698F4A) == 'sub rsp,0x7a8', 'frame 0x7a8 after six pushes')
    ok &= check(at.get(0x2698F54) == 'mov r14,QWORD PTR [rsi+0x18]' and at.get(0x2698F58) == 'add r14,0x10',
                'database handle = Arc payload at self+0x18 (+0x10)')
    ok &= check(at.get(0x2698F67) == 'call 26990d0', 'key builder 0x26990d0 gets rsi=self and rdx=height unchanged')
    ok &= check(at.get(0x2698F77) == 'call 2a0d810', 'get_pinned 0x2a0d810')
    ok &= check(at.get(0x2698F8D) == 'cmp DWORD PTR [rsp+0x18],0x1', 'Option tag tested as dword == 1')
    ok &= check(at.get(0x2698FC4) == 'call 26985d0', 'decode 0x26985d0 is a direct call')
    ok &= check(at.get(0x2698FE9) == 'cmp rbp,0x2' and at.get(0x2698FEF) == 'mov rdi,r12'
                and at.get(0x2698FF2, '').startswith('call QWORD PTR [rip+'),
                'decode Err tested before the pin is destroyed (destroy in each arm)')
    ok &= check(at.get(0x2698FFF) == 'cmp r13,0x2' and at.get(0x269900F) == 'cmp r13,0x3'
                and at.get(0x2699013) == 'jmp 2699021', 'error tag word: <2 no drop, 2 vtable drop, else String')
    ok &= check(at.get(0x26990AC) == 'mov rax,QWORD PTR [r14]' and at.get(0x26990B2) == 'call QWORD PTR [rax]',
                'tag 2 payload dropped through the first vtable slot (anyhow-style)')
    ok &= check(at.get(0x2699036) == 'mov ebp,0x2' and at.get(0x269903B) == 'jmp 2699070',
                'Ok(None) joins the common result write')
    ok &= check(text.count('mov edx,0x3b8') == 2, 'result moved as 0x28 header + 0x3b8 tail twice')
    key = dis(0x26990D0, 0x26990E9)
    ok &= check([i for _, i in key][-1] == 'call 2697f20' and 'mov r15,rdx' in [i for _, i in key],
                'key builder passes self (rsi) unchanged to key_prefix 0x2697f20')
    region = dis(0x2697F20, 0x26991A0)
    calls = {}
    for a, i in region:
        m = re.match(r'call ([0-9a-f]+)$', i)
        if m:
            calls.setdefault(int(m.group(1), 16), []).append(a)
    ok &= check(calls.get(0x26990D0) == [0x2698086, 0x269809C, 0x2698F67], 'key callers in region: scan x2, point')
    ok &= check(calls.get(0x26985D0) == [0x2698337, 0x2698FC4], 'decode callers in region: scan, point')
    ok &= check(calls.get(0x2697F20) == [0x26980A9, 0x26990E4], 'key_prefix callers in region: scan, key')
    print('STATIC PASS' if ok else 'STATIC FAIL')
    return 0 if ok else 1


sys.exit(main())
