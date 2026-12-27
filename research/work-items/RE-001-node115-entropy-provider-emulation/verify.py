#!/usr/bin/env python3
"""RE-001: emulate the node #115 entropy provider 0x17718f0 with hooked imports.

tools/x86_115.py interprets the authenticated bytes of the complete FDE
0x17718f0..0x1771bdc. Each of its eight GLOB_DAT import slots holds a hook
pointer. A hook records its arguments and returns the case's scripted result.
The captured node is never executed, and no syscall, device or OS entropy is
used. Fill bytes are a fixed counter pattern, not entropy.

Default mode re-derives every row and fact and fails on any difference from
vectors.tsv or verification.json; --write regenerates both after review.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x  # noqa: E402
from capstone import CS_ARCH_X86, CS_MODE_64, Cs, __version__ as CAPSTONE  # noqa: E402

ENTRY, END = 0x17718F0, 0x1771BDC
HAS, FD, MUTEX = 0x64F06B0, 0x64F06B8, 0x64FFEC8
PATHS = {0x44D736: b'/dev/random\0', 0x448DA3: b'/dev/urandom\0'}
UNINIT = (1 << 64) - 1
SLOTS = {
    0x64E06B8: 'syscall', 0x64DFFC8: '__errno_location', 0x64E2300: 'pthread_mutex_lock',
    0x64E2308: 'pthread_mutex_unlock', 0x64E2310: 'read', 0x64E2318: 'open',
    0x64E2320: 'poll', 0x64DFE78: 'close',
}
HOOK_BASE = 0x7E00000000
DEST = x.HEAP_BASE + 0x1000
ERRNO = x.HEAP_BASE + 0x40
GUARD = 8
UPPER = 0x5A5A5A5A << 32  # garbage above every int-returning hook result
PADDING = {'nop', 'xchg'}
# name: (va, original byte, patched byte, rows expected to change)
CONTROLS = {
    'uninit-sentinel-minus2': (0x177190E, 0xFF, 0xFE, True),
    'syscall-eintr-compare-5': (0x1771986, 0x04, 0x05, True),
    'read-eintr-compare-5': (0x1771A82, 0x04, 0x05, True),
    'probe-enosys-compare-39': (0x17719BD, 0x26, 0x27, True),
    'probe-eperm-compare-2': (0x17719C3, 0x01, 0x02, True),
    'unexpected-0x80000003': (0x1771A8B, 0x02, 0x03, True),
    'syscall-errno-floor-0x80000009': (0x1771932, 0x01, 0x09, True),
    'poll-eagain-compare-12': (0x1771BAC, 0x0B, 0x0C, True),
    'random-open-flags-0x90000': (0x1771ABF, 0x08, 0x09, True),
    'poll-events-2': (0x1771AE5, 0x01, 0x02, True),
    'padding-int3': (0x1771938, 0x0F, 0xCC, False),
}


def need(value, message):
    if not value:
        raise SystemExit('verify: ' + message)


def word(value):
    return 'UNINIT' if value == UNINIT else str(value)


def s32(value):
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value & 0x80000000 else value


class Mem(x.Memory):
    """Stack/heap memory plus the two .data caches, whose stores are logged."""

    def write(self, addr, count, value):
        if addr in (HAS, FD):
            if count != 8:
                raise x.Halt('partial cache store %#x' % addr)
            self.statics[addr] = value & x.MASK[8]
            self.events.append('%s:=%s' % ('HAS' if addr == HAS else 'FD', word(self.statics[addr])))
            return
        super().write(addr, count, value)


class Rig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory = Mem(image)
        self.pointers = {}
        for index, slot in enumerate(sorted(SLOTS)):
            self.pointers[slot] = HOOK_BASE + 0x100 * index
            # x86_115 calls a hook as hook(machine): register the plain function.
            self.slots[self.pointers[slot]] = getattr(Rig, 'hook_' + SLOTS[slot].strip('_'))

    def start(self, case):
        m = self.memory
        m.reset(0x2000)
        m.statics = dict(self.pointers)
        m.statics[HAS], m.statics[FD] = case['has'], case['fd']
        m.events = self.events = []
        self.script = {k: list(v) for k, v in case['script'].items()}
        self.race = case['race']
        self.produced = 0
        if case['len']:
            m.put_bytes(DEST, bytes(case['len']))
        m.write(ERRNO, 4, 0x5EED)

    def take(self, name):
        if not self.script.get(name):
            raise x.Halt('unscripted call: ' + name)
        entry = self.script[name].pop(0)
        if isinstance(entry, list):
            self.memory.write(ERRNO, 4, entry[1] & 0xFFFFFFFF)
            return entry[0]
        return entry

    def ptr(self, value):
        return '+%d' % (value - DEST) if DEST <= value <= DEST + 64 else hex(value)

    def fill(self, pointer, length, result):
        count = min(result, length) if result > 0 else 0
        if count:
            data = bytes((0x5A + 7 * (self.produced + i)) & 0xFF for i in range(count))
            self.memory.put_bytes(pointer, data)
            self.produced += count

    def hook_syscall(self):
        r = self.regs
        number, pointer, length, flags, al = r[x.RDI], r[x.RSI], r[x.RDX], r[x.RCX], r[x.RAX] & 0xFF
        result = self.take('syscall')
        self.fill(pointer, length, result)
        self.events.append('syscall(%d,%s,%d,%d,al=%d)=%d' % (number, self.ptr(pointer), length, flags, al, result))
        r[x.RAX] = result & x.MASK[8]

    def hook_errno_location(self):
        self.events.append('errno=%d' % s32(self.memory.read(ERRNO, 4)))
        self.regs[x.RAX] = ERRNO

    def hook_read(self):
        r = self.regs
        fd, pointer, length = r[x.RDI], r[x.RSI], r[x.RDX]
        result = self.take('read')
        self.fill(pointer, length, result)
        self.events.append('read(%d,%s,%d)=%d' % (s32(fd), self.ptr(pointer), length, result))
        r[x.RAX] = result & x.MASK[8]

    def hook_open(self):
        r = self.regs
        path = self.memory.bytes_at(r[x.RDI], 16)
        path = path[:path.index(b'\0')].decode()
        result = self.take('open')
        self.events.append('open(%s,%#x,al=%d)=%d' % (path, r[x.RSI] & 0xFFFFFFFF, r[x.RAX] & 0xFF, result))
        r[x.RAX] = UPPER | result & 0xFFFFFFFF

    def hook_poll(self):
        r = self.regs
        m = self.memory
        record = (s32(m.read(r[x.RDI], 4)), m.read(r[x.RDI] + 4, 2), m.read(r[x.RDI] + 6, 2))
        result = self.take('poll')
        self.events.append('poll({fd=%d,events=%d,revents=%d},%d,%d)=%d' % (*record, r[x.RSI], s32(r[x.RDX]), result))
        r[x.RAX] = UPPER | result & 0xFFFFFFFF

    def hook_close(self):
        self.events.append('close(%d)' % s32(self.regs[x.RDI]))
        self.regs[x.RAX] = UPPER

    def hook_pthread_mutex_lock(self):
        need(self.regs[x.RDI] == MUTEX, 'lock argument')
        self.events.append('lock')
        if self.race is not None:
            self.memory.statics[FD] = self.race
            self.events.append('other-thread:FD=%d' % self.race)
        self.regs[x.RAX] = UPPER

    def hook_pthread_mutex_unlock(self):
        need(self.regs[x.RDI] == MUTEX, 'unlock argument')
        self.events.append('unlock')
        self.regs[x.RAX] = UPPER


def cases():
    rows = []

    def add(name, has, fd, script, length=32, race=None):
        rows.append({'name': name, 'len': length, 'has': has, 'fd': fd, 'script': script, 'race': race})
    u = UNINIT
    # getrandom(2) path: cached availability 1, or any value other than 0 and UNINIT.
    add('g-full', 1, u, {'syscall': [32]})
    add('g-split', 1, u, {'syscall': [10, 22]})
    add('g-bytewise', 1, u, {'syscall': [1] * 32})
    add('g-eintr', 1, u, {'syscall': [[-1, 4], 32]})
    add('g-eintr-split', 1, u, {'syscall': [16, [-1, 4], 16]})
    add('g-eagain', 1, u, {'syscall': [[-1, 11]]})
    add('g-enosys-cached', 1, u, {'syscall': [[-1, 38]]})
    add('g-efault', 1, u, {'syscall': [[-1, 14]]})
    add('g-errno0', 1, u, {'syscall': [[-1, 0]]})
    add('g-errno-negative', 1, u, {'syscall': [[-1, -5]]})
    add('g-zero', 1, u, {'syscall': [0]})
    add('g-minus2', 1, u, {'syscall': [-2]})
    add('g-overcount', 1, u, {'syscall': [33]})
    add('g-split-overcount', 1, u, {'syscall': [31, 2]})
    add('g-cache-2', 2, u, {'syscall': [32]})
    add('g-len0', 1, u, {}, length=0)
    # A cached descriptor does not take precedence over a nonzero availability word.
    add('g-fd-cached', 1, 7, {'syscall': [32]})
    # Results outside the i32 range: both loops test all 64 bits of RAX.
    add('g-above-u32', 1, u, {'syscall': [(1 << 32) + 32]})
    add('g-below-i32', 1, u, {'syscall': [-(1 << 32) - 1]})
    # First call from the load-time state: probe syscall(318, 1, 0, 0), then cache.
    add('p-ok', u, u, {'syscall': [0, 32]})
    add('p-enosys', u, u, {'syscall': [[-1, 38]], 'open': [3, 4], 'poll': [1], 'read': [32]})
    add('p-eperm', u, 5, {'syscall': [[-1, 1]], 'read': [32]})
    add('p-einval', u, u, {'syscall': [[-1, 22], 32]})
    add('p-errno0', u, u, {'syscall': [[-1, 0], 32]})
    add('p-positive', u, u, {'syscall': [5, 32]})
    add('p-len0', u, u, {'syscall': [0]}, length=0)
    add('p-len0-enosys', u, u, {'syscall': [[-1, 38]], 'open': [3, 4], 'poll': [1]}, length=0)
    # The probe's `test rax,rax; jns` also reads all 64 bits.
    add('p-below-i32-enosys', u, 7, {'syscall': [[-(1 << 32), 38]], 'read': [32]})
    add('p-above-i32', u, u, {'syscall': [1 << 31, 32]})
    # Probe errnos other than 38 and 1 cache 1, and errno 4 is not retried.
    add('p-eintr', u, u, {'syscall': [[-1, 4], 32]})
    add('p-eagain', u, u, {'syscall': [[-1, 11], 32]})
    add('p-eacces', u, u, {'syscall': [[-1, 13], 32]})
    add('p-errno-minus1', u, u, {'syscall': [[-1, -1], 32]})
    add('p-ok-fd-cached', u, 7, {'syscall': [0, 32]})
    # Device path with a cached descriptor.
    add('f-cached', 0, 7, {'read': [32]})
    add('f-split', 0, 7, {'read': [8, 24]})
    add('f-eintr', 0, 7, {'read': [[-1, 4], 32]})
    add('f-eagain', 0, 7, {'read': [[-1, 11]]})
    add('f-eof', 0, 7, {'read': [0]})
    add('f-overcount', 0, 7, {'read': [40]})
    add('f-errno0', 0, 7, {'read': [[-1, 0]]})
    add('f-fd-upper-bits', 0, (1 << 32) | 7, {'read': [32]})
    add('f-len0', 0, 7, {}, length=0)
    add('f-above-u32', 0, 7, {'read': [(1 << 32) + 32]})
    add('f-below-i32', 0, 7, {'read': [-(1 << 32) - 1]})
    # Device initialization under the mutex.
    add('i-ok', 0, u, {'open': [3, 4], 'poll': [1], 'read': [32]})
    add('i-race', 0, u, {'read': [32]}, race=9)
    add('i-open-eintr', 0, u, {'open': [[-1, 4], 3, [-1, 4], 4], 'poll': [1], 'read': [32]})
    add('i-random-enoent', 0, u, {'open': [[-1, 2]]})
    add('i-random-errno0', 0, u, {'open': [[-1, 0]]})
    add('i-random-eagain', 0, u, {'open': [[-1, 11]]})
    add('i-poll-eintr', 0, u, {'open': [3, 4], 'poll': [[-1, 4], 1], 'read': [32]})
    add('i-poll-eagain', 0, u, {'open': [3, 4], 'poll': [[-1, 11], 1], 'read': [32]})
    add('i-poll-enomem', 0, u, {'open': [3], 'poll': [[-1, 12]]})
    add('i-poll-errno0', 0, u, {'open': [3], 'poll': [[-1, 0]]})
    add('i-poll-zero', 0, u, {'open': [3, 4], 'poll': [0], 'read': [32]})
    add('i-urandom-eacces', 0, u, {'open': [3, [-1, 13]], 'poll': [1]})
    add('i-urandom-errno0', 0, u, {'open': [3, [-1, 0]], 'poll': [1]})
    add('i-urandom-eagain', 0, u, {'open': [3, [-1, 11]], 'poll': [1]})
    add('i-fd0', 0, u, {'open': [0, 0], 'poll': [1], 'read': [32]})
    add('i-read-eio', 0, u, {'open': [3, 4], 'poll': [1], 'read': [[-1, 5]]})
    return rows


HEAD = ['case', 'len', 'has_before', 'fd_before', 'script', 'status', 'has_after', 'fd_after', 'buffer', 'trace']


def run_case(rig, case):
    rig.start(case)
    try:
        rax = rig.run(ENTRY, {x.RDI: DEST, x.RSI: case['len']})
        leftover = sorted(k for k, v in rig.script.items() if v)
        if leftover:
            raise x.Halt('unused script: ' + ','.join(leftover))
        if rig.memory.bytes_at(DEST + case['len'], GUARD) != bytes([x.STACK_MARK]) * GUARD:
            raise x.Halt('write past the request')
    except x.Halt as error:
        return [case['name'], str(case['len']), word(case['has']), word(case['fd']), '-', 'halt:' + str(error), '-', '-', '-', '-']
    m = rig.memory
    data = m.bytes_at(DEST, case['len']).hex() if case['len'] else '-'
    return [case['name'], str(case['len']), word(case['has']), word(case['fd']),
            json.dumps(case['script'], separators=(',', ':')), '%#x' % rax,
            word(m.statics[HAS]), word(m.statics[FD]), data, ' '.join(rig.events)]


def derive(image, patches=None):
    rig = Rig(image, patches)
    rows = [run_case(rig, case) for case in cases()]
    return rows, rig.seen


def static_facts(image):
    start, end = image.exact_fde(ENTRY)
    need((start, end) == (ENTRY, END), 'FDE extent')
    body = bytes(image.blob[image.offset(ENTRY):image.offset(ENTRY) + END - ENTRY])
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(body, ENTRY))
    need(b''.join(i.bytes for i in insns) == body, 'complete Capstone partition')
    dyn, strings = image.named['.dynsym'], image.named['.dynstr']

    def symbol(index):
        at = struct.unpack_from('<I', image.blob, dyn['offset'] + 24 * index)[0] + strings['offset']
        return image.blob[at:image.blob.index(b'\0', at)].decode()
    bindings = {}
    for slot, kind, addend, index in image.relocations():
        if slot in SLOTS:
            need(kind == 6 and addend == 0 and symbol(index) == SLOTS[slot], 'binding %#x' % slot)
            bindings['%#x' % slot] = 'R_X86_64_GLOB_DAT ' + SLOTS[slot]
    need(len(bindings) == len(SLOTS), 'every slot bound')
    caches = {}
    for name, va in (('has_getrandom', HAS), ('device_fd', FD)):
        section = [s for s in image.sections if s['address'] <= va < s['address'] + s['size']]
        need(len(section) == 1 and section[0]['name'] == '.data', name + ' section')
        initial = int.from_bytes(image.blob[image.offset(va):image.offset(va) + 8], 'little')
        need(initial == UNINIT, name + ' initial value')
        caches[name] = {'va': hex(va), 'section': '.data', 'initial': word(initial)}
    mutex = [s for s in image.sections if s['address'] <= MUTEX < s['address'] + s['size']]
    need(len(mutex) == 1 and mutex[0]['name'] == '.bss', 'mutex section')
    caches['mutex'] = {'va': hex(MUTEX), 'section': '.bss'}
    for va, text in PATHS.items():
        need(bytes(image.blob[image.offset(va):image.offset(va) + len(text)]) == text, 'path %#x' % va)
    return insns, {
        'fde': [hex(ENTRY), hex(END)], 'bytes': END - ENTRY, 'instructions': len(insns),
        'body_sha256': hashlib.sha256(body).hexdigest(), 'slots': bindings, 'globals': caches,
        'paths': {hex(va): text[:-1].decode() for va, text in PATHS.items()},
    }


def summarize(rows):
    statuses = {}
    for row in rows:
        statuses.setdefault(row[5], []).append(row[0])
    return statuses


EXPECTED_README_MD_SHA256 = 'dc683e05be0730b50e5739a0ea2767d91897385ec6945546c330ed1567d1fc1d'

def readme_md_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_README_MD_SHA256 else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md', 'rb').read()):
        raise AssertionError('README.md exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    image = x.load_image()
    insns, facts = static_facts(image)
    rows, seen = derive(image)
    need(not any(r[5].startswith('halt:') for r in rows), 'baseline halt: ' + str([r for r in rows if r[5].startswith('halt:')]))
    addresses = {i.address for i in insns}
    missed = sorted(addresses - seen)
    need(all(i.mnemonic in PADDING for i in insns if i.address in missed), 'only padding is unexecuted')
    controls = {}
    for name, (va, old, new, differ) in CONTROLS.items():
        need(image.blob[image.offset(va)] == old, 'control byte ' + name)
        patched, _ = derive(image, {va: new})
        changed = [a[0] for a, b in zip(rows, patched) if a != b]
        need(bool(changed) == differ, 'control outcome ' + name)
        controls[name] = {'va': hex(va), 'byte': '%02x->%02x' % (old, new), 'rows_changed': len(changed),
                          'first': changed[0] if changed else None, 'expected_to_differ': differ}
    result = {
        'target_sha256': x.SHA256, 'coordinate_system': 'ELF virtual addresses', **facts,
        'cases': len(rows), 'executed_instructions': len(addresses & seen),
        'unexecuted_padding': [hex(a) for a in missed], 'statuses': summarize(rows), 'controls': controls,
        'capstone': CAPSTONE,
        'limits': 'Import bodies are hooks; kernel, libc and device behaviour, concurrency and entropy quality are not established.',
    }
    tsv = '#' + '\t'.join(HEAD) + '\n' + ''.join('\t'.join(r) + '\n' for r in rows)
    text = json.dumps(result, indent=2, sort_keys=True) + '\n'
    if args.write:
        (P / 'vectors.tsv').write_text(tsv)
        (P / 'verification.json').write_text(text)
    else:
        need((P / 'vectors.tsv').read_text() == tsv, 'vectors.tsv drift')
        need((P / 'verification.json').read_text() == text, 'verification.json drift')
    print(json.dumps({'cases': len(rows), 'executed': len(addresses & seen), 'instructions': len(insns),
                      'statuses': {k: len(v) for k, v in result['statuses'].items()},
                      'controls': {k: v['rows_changed'] for k, v in controls.items()}}))


if __name__ == '__main__':
    main()
