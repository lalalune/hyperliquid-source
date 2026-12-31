"""Compare the two optional signer inputs in Bridge2's deposit tracker."""
import argparse
import itertools
import json
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

from capstone import x86 as x

from compare import CALLEES, compare, controls
from decision import decode
from result import HERE, ROOT, Image, analyze, digest, reject, require, trial, v

DEPOSIT = 0x368d380
CALLER = 0x3f0e670
SITE = 0x3f0e6a2
EXTRA = {
    0x35beca0: 'search_tree', 0x45544d0: 'binary_search_by', 0x35be980: 'search_tree',
    0x45541a0: 'binary_search_by', 0x4352bd0: 'SatSum7sat_sum', 0x3cc6eb0: '5entry',
    0x3f164a0: 'or_default', 0x3cc9260: '5entry', 0x3f178b0: 'or_default',
    0x3687710: '6quorum', 0x3ce23d0: '6insert', 0x391c6a0: 'clone_subtree',
    0x4587ab0: '5clone', 0x36d69c0: 'Payload', 0x3db8c30: 'SpecFromIter',
}


def provenance(insns, node, first, second):
    """Follow byte origins from R8 to the two staging slots before iteration."""
    end, slot, tag = (0xe6, 0x290, 7) if node else (0xd2, 0x2a0, 15)
    require([(insns[k].mnemonic, insns[k].op_str) for k in (0x3b, 0x3f)] ==
            [('movzx', 'edx, byte ptr [r8]'), ('movzx', 'ecx, byte ptr [r8 + 0x21]')],
            'tag reads')
    require([(insns[k].mnemonic, insns[k].op_str) for k in (0x44, 0x48)] ==
            [('lea', 'r12, [r14 + 1]'),
             ('mov', 'qword ptr [rsp + 0x310], r12' if node else 'qword ptr [rsp + 0x300], r12')],
            'intervening instructions')
    source = set(range(1, 33) if first else ()) | set(range(34, 54) if second else ())
    stack, regs, loads, tests = {}, {}, [], []
    pc, base = 0x50, 0
    for _ in range(50):
        if pc == end:
            break
        require(pc in insns and 0x50 <= pc < end, 'unexpected edge')
        i = insns[pc]
        pc += i.size
        if i.mnemonic == 'cmp':
            require(i.op_str == ('cl, 1' if tests else 'dl, 1')
                    and insns[pc].mnemonic == 'jne', 'presence test')
            tests.append(second if tests else first)
        elif i.mnemonic == 'jne':
            require(tests, 'missing test')
            if not tests[-1]:
                pc = i.operands[0].imm
        elif i.mnemonic == 'add':
            require(i.op_str == 'r8, 0x22', 'second payload')
            base += 34
        elif i.mnemonic == 'xor':
            require(i.op_str == 'esi, esi', 'first discriminant')
            regs['sil'] = ['tag0']
        elif i.mnemonic == 'mov' and i.operands[1].type == x.X86_OP_IMM:
            require(i.op_str in ('al, 2', 'sil, 2', 'al, 1'), 'tag constant')
            regs[i.reg_name(i.operands[0].reg)] = ['tag'+str(i.operands[1].imm)]
        else:
            require(i.mnemonic in ('mov', 'movups', 'movaps', 'movdqa'), 'copy opcode')
            dst, src = i.operands
            load = src.type == x.X86_OP_MEM
            mem, reg = (src, dst) if load else (dst, src)
            require(mem.type == x.X86_OP_MEM and reg.type == x.X86_OP_REG
                    and not mem.mem.index and not mem.mem.segment and mem.size == reg.size, 'copy form')
            name = i.reg_name(reg.reg)
            offset, width = mem.mem.disp, mem.size
            if mem.mem.base == x.X86_REG_R8:
                ids = list(range(base+offset, base+offset+width))
                require(load and set(ids) <= source, 'inactive or out-of-bounds payload read')
                regs[name] = ids
                loads.extend(ids)
            else:
                require(mem.mem.base == x.X86_REG_RSP, 'stack slot')
                if load:
                    regs[name] = [stack.get(k) for k in range(offset, offset+width)]
                else:
                    require(name in regs and len(regs[name]) == width, 'register width')
                    for j, origin in enumerate(regs[name]):
                        stack[offset+j] = origin
            if name == 'eax' and load:
                regs['al'] = regs[name][:1]
    require(pc == end and tests == [first, second] and sorted(loads) == sorted(source), 'payload coverage')
    require(regs['sil'] == ['tag0' if first else 'tag2']
            and stack.get(tag) == ('tag1' if second else 'tag2'), 'output discriminants')
    left = [stack.get(slot+i) for i in range(32)]
    right = [stack.get(0x200+i) for i in range(20)]
    require(left == (list(range(1, 33)) if first else [None]*32), 'first slot')
    if second:
        require(right == list(range(34, 54)), 'second slot')
    else:
        expected = list(range(1, 21)) if first and node else [None]*20
        require(right == expected, 'inactive second slot')
    return dict(first=first, second=second, reads=loads, first_slot=left, second_slot=right)


def stage(body, node):
    code = decode(body, 0)
    cases = [provenance(code, node, *pair) for pair in itertools.product([0, 1], repeat=2)]
    rows = []
    for pc, i in code.items():
        if 0x3b <= pc < (0xe6 if node else 0xd2):
            rows.append([pc, i.bytes.hex(), i.mnemonic, i.op_str])
    return dict(cases=cases, instructions=rows)


def inspect(node, image):
    (pc, size), = [(a, n) for a, (name, n) in image.symbols.items() if name == 'a368d380']
    require(size == 3824, 'Rust extent')
    left, right = analyze(node, DEPOSIT, 3933, 37), analyze(image, pc, size, 37)
    with patch.dict(CALLEES, EXTRA):
        compare(left, right)
        checks = controls(left, right)
    source = image.read(pc, size)
    rejects = 0
    for side, body, row in [(True, node.read(DEPOSIT, 3933), left), (False, source, right)]:
        row['staging'] = stage(body, side)
        for offset in (0x43, 0x59, 0x5e, 0x63, 0x92 if side else 0x78):
            bad = bytearray(body)
            bad[offset] ^= 1
            reject(stage, bad, side)
            rejects += 1
    checks['staging'] = rejects
    return source, dict(target_sha256=v.SHA, caller=CALLER, site=SITE, node=left, probe=right, controls=checks)


def equal_length(node, image):
    (pc, size), = [(a, n) for a, (name, n) in image.symbols.items() if name == 'a368d380']
    require(size == 3933, 'control size')
    left = analyze(node, DEPOSIT, size, 37)
    right = analyze(image, pc, size, 37)
    with patch.dict(CALLEES, EXTRA):
        compare(left, right)
        checks = controls(left, right)
    pairs = [[a['offset'], b['offset']] for a, b in zip(left['fields'], right['fields'], strict=True)]
    moved = sum(a != b for a, b in pairs)
    require(moved == 18 and pairs[-18:] == [[a, a] for a, b in pairs[-18:]], 'field positions')
    body = image.read(pc, size)
    target = node.read(DEPOSIT, size)
    diff = [k for k in range(size) if body[k] != target[k]]
    require(diff and right['unwind']['table'] != left['unwind']['table'], 'expected negative control')
    return body, dict(target_sha256=v.SHA, target_body_sha256=left['sha256'], probe=right,
                      offset_pairs=pairs, moved=moved, raw_equal=size-len(diff),
                      raw_differences=diff, controls=checks)


def variant(node, directory):
    path = directory/'probe/src/main.rs'
    text = path.read_text()
    for before, after in [
        ('It(self.first.take().map(Signer::First).into_iter().chain(self.second.take().map(Signer::Second)))',
         '''let mut t = self.first.take().map(Signer::First);
            let a = t.into_iter();
            t = self.second.take().map(Signer::Second);
            It(a.chain(t))'''),
        ('for signer in x.all() {',
         'let mut it = std::mem::ManuallyDrop::new(x.all()); while let Some(signer)=it.next() {'),
    ]:
        require(text.count(before) == 1, 'variant anchor')
        text = text.replace(before, after)
    path.write_text(text)
    args = ['--offline', '--locked', '-j1', '--manifest-path', str(directory/'probe/Cargo.toml'),
            '--target-dir', str(directory/'target')]
    subprocess.run(['cargo', '+1.95.0', 'test', *args, 'deposit_signer_lanes_and_limit'], check=True)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', *args, '--', '-C',
                    'link-arg=-Wl,--emit-relocs', '-C', 'llvm-args=-memssa-check-limit=8'], check=True)
    return equal_length(node, Image((directory/'target/release/signature_pair_probe').read_bytes(), False))


def run(node, directory):
    body, _ = trial(node, directory)
    require(body == (HERE/'result.bin').read_bytes(), 'wrong build')
    primary = inspect(node, Image((directory/'target/release/signature_pair_probe').read_bytes(), False))
    return primary, variant(node, directory)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'capture')
    node = Image(data, True)
    call = decode(node.read(CALLER, node.frames[CALLER]['end']-CALLER), CALLER)[SITE]
    require(call.mnemonic == 'call' and call.operands[0].imm == DEPOSIT, 'deposit caller')
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        first = run(node, Path(tmp)/'a')
        require(first == run(node, Path(tmp)/'b'), 'unstable build')
    (body, record), (other, control) = first
    for name, out in [('variant.bin', other), ('variant.json', (json.dumps(control, indent=1, sort_keys=True)+'\n').encode()),
                      ('signers.bin', body), ('signers.json', (json.dumps(record, indent=1, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(out)
        require((HERE/name).read_bytes() == out, name)
    print('Two builds agree. 0x368d380 target 3933 B vs probe 3824 B, unmatched.')
    for name in ('node', 'probe'):
        row = record[name]
        print(name, row['instruction_count'], 'instructions,', len(row['fields']),
              'references,', len(row['unwind']['edges']), 'protected calls')
        print('first only, second slot', row['staging']['cases'][2]['second_slot'])
    print(record['controls'])
    print('Equal-length control', control['raw_equal'], 'of', len(other),
          'raw bytes equal,', control['moved'], 'of 37 fields moved, LSDA differs')


if __name__ == '__main__':
    main()
