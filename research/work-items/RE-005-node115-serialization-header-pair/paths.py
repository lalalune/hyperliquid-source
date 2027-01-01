"""Static, instruction-level path comparison for the mismatched header candidates."""
import hashlib
import json
from pathlib import Path
import re
import runpy

HERE = Path(__file__).resolve().parent
h = runpy.run_path(str(HERE/'rebuild.py'))
check = h['check']
LOW = h['LOW']
ROTATE = {'r13': 'rbp', 'rbp': 'r15', 'r15': 'r13'}


def enumerate_paths(ins, refs, sites, rotate):
    def walk(pc, tokens, seen):
        while True:
            check(pc in ins and pc not in seen, 'cycle or missing instruction')
            seen.add(pc)
            i = ins[pc]
            op, args = i.mnemonic, i.op_str
            if op.startswith('j'):
                dest = i.operands[0].imm
                if op == 'jmp':
                    pc = dest
                    continue
                taken, other = {'ja': ('above', 'below/equal'), 'je': ('zero', 'nonzero'),
                                'jne': ('nonzero', 'zero')}[op]
                yield from walk(dest, tokens+(taken,), seen.copy())
                tokens += (other,)
            else:
                role = refs.get(pc)
                if role:
                    args = args.split(',')[0]+', '+role if op == 'lea' else role
                if rotate and op not in ('push', 'pop'):
                    args = re.sub(r'\b(r13|r15|rbp)([bdw]?)\b',
                                  lambda m: ROTATE[m[1]]+m[2], args)
                tokens += ((op+' '+args).strip(),)
                if op == 'ret' or role in ('_Unwind_Resume', 'panic_in_cleanup'):
                    yield tokens
                    break
            pc += i.size

    roots = [0]+list(dict.fromkeys(r['pad'] for r in sites if r['pad']))
    return [list(walk(root, (), set())) for root in roots]


def canonical(path, a, source):
    seq = list(path)
    if a == LOW and source:
        # The error return populates disjoint tag and count fields.
        tag = 'mov byte ptr [rbx + 8], al'
        count = 'mov qword ptr [rbx + 0x10], rcx'
        if count in seq and seq[seq.index(count)-1] == tag:
            k = seq.index(count)
            seq[k-1:k+1] = [count, tag]
        # The input slice, decoder, stack and return storage must be disjoint.
        load = 'mov rbp, qword ptr [rcx + 7]'
        if load in seq:
            k = seq.index(load)
            check(seq[k+1:k+7] == [
                'mov qword ptr [r12 + 0x10], rdx', 'mov qword ptr [r12 + 0x18], rax',
                'mov eax, dword ptr [rcx]', 'mov edx, dword ptr [rcx + 3]',
                'mov dword ptr [rsp + 0xb], edx', 'mov dword ptr [rsp + 8], eax'], 'address loads')
            seq.insert(k+6, seq.pop(k))
            check(seq[k+7:k+11] == [
                'mov eax, dword ptr [rcx + 0xf]', 'mov dword ptr [rsp], eax',
                'movzx eax, byte ptr [rcx + 0x13]', 'mov byte ptr [rsp + 4], al'], 'address tail')
            seq[k+7:k+11] = seq[k+9:k+11]+seq[k+7:k+9]
        store = 'mov qword ptr [rbx + 0x123], rbp'
        if store in seq:
            k = seq.index('mov dword ptr [rbx + 0x11c], edx')+1
            end = seq.index(store)
            check(end > k and all('rbp' not in line and line.split()[0] in
                                  ('mov', 'movzx', 'lea', 'movaps', 'movups') for line in seq[k:end]),
                  'saved address register')
            for line in seq[k:end]:
                if '[rbx' in line:
                    m = re.fullmatch(r'mov(?:ups|aps)? (\w+) ptr \[rbx(?: \+ (0x\w+|[0-9]+))?\], \w+', line)
                    check(m is not None, 'unexpected result access '+line)
                    size = {'byte': 1, 'dword': 4, 'qword': 8, 'xmmword': 16}[m[1]]
                    start = int(m[2] or "0", 0)
                    check(start+size <= 0x123 or start >= 0x12b, 'overlap')
            seq.insert(k, seq.pop(end))
    # Only the parent-error path loads a temporary before the capacity branch.
    temp, slot = ('r15', '0x10') if a == LOW else ('r13', '8')
    addr = 'qword ptr [rsp + '+slot+']'
    load = 'mov '+temp+', '+addr
    if not source and load in seq:
        k = seq.index(load)
        if a == LOW:
            check(seq[k+1:k+4] == ['movabs rax, 0x8000000000000000',
                                    'mov qword ptr [rbx], rax', 'test r14, r14'], 'reload schedule')
            seq.insert(k+3, seq.pop(k))
            k += 3
        check(seq[k-1] == 'test r14, r14', 'capacity')
        seq[k] = 'mov rdi, '+addr
        if seq[k+1] == 'nonzero':
            check(seq[k+2:k+7] == ['shl r14, 5', 'mov rdi, '+temp, 'mov rsi, r14',
                                    'xor edx, edx', 'call _rjem_sdallocx'], 'deallocation arguments')
            check(len(seq) == k+7+9, 'intervening operation')
            seq.pop(k+3)
        else:
            check(seq[k+1] == 'zero' and len(seq) == k+2+9, 'expected conditional')
        check(seq[-9:] == ['mov rax, rbx', 'add rsp, '+('0x228' if a == LOW else '0x248'),
                           'pop rbx', 'pop r12', 'pop r13', 'pop r14', 'pop r15', 'pop rbp', 'ret'],
              'register restore')
    return tuple(seq)


def compare(a, row, z, b):
    result = []
    for source, code in enumerate((z, b)):
        ins = h['decode'](code)
        refs = h['references'](a, code, ins, row['fields'] if source else None)
        groups = enumerate_paths(ins, refs, row['source_sites' if source else 'target_sites'], source and a == LOW)
        result.append([sorted(canonical(path, a, source) for path in group) for group in groups])
    check(result[0] == result[1], 'instruction paths')
    return result[0]


def corruptions(a, row, z, b):
    # Mutate dataflow while keeping all conditional tests and call-site groups.
    slot = '0x10' if a == LOW else '8'
    count = 0
    for i in h['decode'](b).values():
        if i.mnemonic == 'shl' and i.op_str == 'r14, 5':
            pos = i.address+i.size-1
        elif i.mnemonic == 'mov' and i.op_str == 'rdi, qword ptr [rsp + '+slot+']':
            pos = i.address+i.size-1
        else:
            continue
        bad = bytearray(b)
        bad[pos] ^= 1
        ins = h['decode'](bad)
        refs = h['references'](a, bad, ins, row['fields'])
        check(h['traces'](ins, refs, row['source_sites']) == row['paths'], 'changed branch trace')
        try:
            compare(a, row, z, bad)
        except ValueError as err:
            check(str(err) == 'instruction paths', 'unexpected rejection')
        else:
            raise ValueError('missed dataflow change')
        count += 1
    check(count == 6, 'control coverage')
    return count


def main():
    blob = (HERE/'bodies.bin').read_bytes()
    data = (h['ROOT']/h['TARGET']).read_bytes()
    check(h['sha'](data) == h['SHA'], 'digest')
    t = h['frame']['Target'](data)
    print('RE-005 Linux x86-64 #115', h['SHA'])
    rows = json.loads((HERE/'records.json').read_bytes())['results']
    check([r['start'] for r in rows] == [hex(LOW), hex(h['HIGH'])], 'header set')
    for row in rows:
        a = int(row['start'], 16)
        z = t.body(a, row['target_size'])
        b = blob[row['offset']:row['offset']+row['size']]
        check(h['sha'](b) == row['sha256'] and h['sha'](z) == row['target_sha256'], 'body hashes')
        groups = compare(a, row, z, b)
        check(list(map(len, groups)) == list(map(len, row['paths'])), 'path count')
        count = corruptions(a, row, z, b)
        digest = hashlib.sha256(json.dumps(groups, separators=(',', ':'), sort_keys=True).encode()).hexdigest()
        print(hex(a), list(map(len, groups)), sum(len(p) for g in groups for p in g), 'tokens', digest)
        print('rejected', count, 'shift or reload mutations invisible to branch traces')


if __name__ == '__main__':
    main()
