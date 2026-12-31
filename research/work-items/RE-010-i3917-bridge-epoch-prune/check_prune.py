"""Measure the wave-7 pruning caller. Unequal extents never earn byte credit."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HARNESS = HERE.parent / 'RE-011-i3917-bridge-fde-wave7/bridge_w7_harness'
sys.path.insert(0, str(HERE.parent / 'RE-010-i3917-bridge-finalized-flow'))
from compare import Image, analyze, shape, require, reject, digest, v

START, END = 0x368a570, 0x368accc
CALLER, SITE = 0x44d7f10, 0x44d8105
DIRECT = {
    0x3cecbf0: 'split_off', 0x390c0c0: 'dying_next', 0x458c2b0: 'VecDeque',
    0x37c6450: '4next', 0x3935fe0: 'BTreeMap', 0x393a980: 'IntoIter',
    0x393f900: 'IntoIter', 0x4532250: 'u5b$$LP$u64', 0x36d44f0: 'Entry40',
    0x36d9080: 'IntoIter', 0x36d8df0: 'L1Map', 0x63f0a50: 'plt',
}
GOT = {
    0x64df498: ('0x141e264', 'handle_error'), 0x64df480: ('0x6355830', '_rjem_malloc'),
    0x64df4a0: ('0x635de30', '_rjem_sdallocx'), 0x64e8d00: ('0x43bbcd0', 'grow_one'),
    0x64df4c0: ('0x1680cab', 'panic_in_cleanup'),
}


def compile_probe(directory):
    crate = directory / 'harness'
    shutil.copytree(HARNESS, crate)
    args = ['+1.95.0', '--release', '--locked', '--offline', '-j4', '--manifest-path',
            str(crate/'Cargo.toml'), '--target-dir', str(directory/'target'),
            '-p', 'main_stub', '--bin', 'w7_split']
    subprocess.run(['cargo', args[0], 'rustc', *args[1:], '--', '-C',
                    'link-arg=-Wl,--emit-relocs'], check=True)
    body = (directory/'target/release/w7_split').read_bytes()
    with (crate/'main_stub/src/bin/w7_split.rs').open('a') as out:
        out.write('\n'+(HERE/'limits.rs').read_text())
    subprocess.run(['cargo', args[0], 'test', *args[1:], 'prune_tests'], check=True)
    return body


def instructions(image, pc, size):
    code = image.read(pc, size)
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows = list(dis.disasm(code, pc))
    require(sum(i.size for i in rows) == size, 'partial disassembly')
    kept = [i for i in rows if i.id != capstone.x86.X86_INS_NOP]
    ids = {i.address: n for n, i in enumerate(kept)}
    def item(i):
        if i.mnemonic.startswith('j'):
            return [i.mnemonic, ids[int(i.op_str, 16)]]
        if i.mnemonic == 'call':
            return ['call', i.bytes[:-4].hex()]
        return [i.mnemonic, i.op_str]
    return [item(i) for i in kept], [[hex(i.address), i.bytes.hex()] for i in kept]


def differences(left, right):
    require(len(left) == len(right) == 421, 'instruction count')
    return [[n, a, b] for n, (a, b) in enumerate(zip(left, right)) if a != b]


def verify_rows(left, right, expected):
    require(differences(left, right) == expected, 'unrecorded instruction change')


def verify_edges(left, right):
    require(shape(left) == shape(right), 'control or exception mismatch')
    used = set()
    for a, b in zip(left['fields'], right['fields'], strict=True):
        dst = a['destination']
        used.add(dst)
        if dst in GOT:
            address, tag = GOT[dst]
            require(a['kind'] == 9 and a['meaning'] == address, 'GOT resolution')
        else:
            require(dst in DIRECT and a['kind'] == 4, 'direct destination')
            tag = DIRECT[dst]
        require(tag in b['meaning'], 'probe symbol')
    require(used == DIRECT.keys() | GOT.keys(), 'callee set')


def inspect(node, data):
    probe = Image(data, False)
    (pc, size), = [(a, n) for a, (name, n) in probe.symbols.items() if name.endswith('prune_before')]
    require(size == 1885 and END-START == 1884, 'unexpected extent')
    left, right = analyze(node, START, END-START, 27), analyze(probe, pc, size, 27)
    verify_edges(left, right)
    a, raw_a = instructions(node, START, END-START)
    b, raw_b = instructions(probe, pc, size)
    delta = differences(a, b)
    require([r[0] for r in delta] == [50, 53, 59, 60, 61, 66, 73, 313, 314, 317, 320, 329,
                                     332, 335, 338, 339, 344, 345, 346, 370, 371, 376, 377, 378],
            'difference sites')
    for n in (344, 376):
        require(a[n:n+2] == b[n+1:n+3] and a[n+2] == ['mov', 'rdi, rbx']
                and b[n] == ['mov', 'rdi, qword ptr [rsp + 0x58]'], 'destructor reload')
    for n in range(len(b)):
        bad = b.copy()
        bad[n] = ['changed', '']
        reject(verify_rows, a, bad, delta)
    reject(verify_rows, a, b[:-1], delta)
    for j, row in enumerate(right['fields']):
        fields = right['fields'].copy()
        fields[j] = dict(row, meaning='wrong')
        reject(verify_edges, left, dict(right, fields=fields))
    for j, edge in enumerate(right['unwind']['edges']):
        edges = right['unwind']['edges'].copy()
        edges[j] = dict(edge, landing=edge['site'])
        reject(verify_edges, left, dict(right, unwind=dict(right['unwind'], edges=edges)))
    print('target', END-START, 'probe', size, 'ordered instructions', len(a), 'differences', len(delta))
    print('transfers', len(left['transfers']), 'calls', len(left['fields']), 'protected',
          len(left['unwind']['edges']), 'LSDA ranges', len(left['unwind']['sites']))
    print('Rejected 421 instruction substitutions, one omission, 27 wrong symbols and',
          len(right['unwind']['edges']), 'wrong pads')
    return probe.read(pc, size), dict(node_sha256=v.SHA, caller=CALLER, site=SITE, target=left,
        probe=right, differences=delta, target_instructions=raw_a, probe_instructions=raw_b)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'wrong capture')
    node = Image(data, True)
    require(node.frames[CALLER]['end'] == 0x44d83e2, 'caller extent')
    call = node.read(SITE, 5)
    require(call[0] == 0xe8 and SITE+5+int.from_bytes(call[1:], 'little', signed=True) == START,
            'direct prune call')
    print('RE-010 #3917 node #115', v.SHA, flush=True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        first = inspect(node, compile_probe(Path(tmp)/'a'))
        require(first == inspect(node, compile_probe(Path(tmp)/'b')), 'unstable comparison')
    body, record = first
    for name, blob in [('body.bin', body), ('records.json', (json.dumps(record, indent=1, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, 'record drift '+name)
    print('Two builds agree. Unequal full extents, no registration.')


if __name__ == '__main__':
    main()
