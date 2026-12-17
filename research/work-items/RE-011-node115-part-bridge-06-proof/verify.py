"""Static #115 deposit return ABI differential. Run from the repository root."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY, END = 0x44D6400, 0x44D667C
TREE, FLAT, REPORT, VOTE = 0x35BE700, 0x4556720, 0x3F0E280, 0x3F0E670
OWNER, ACTION, OUT = (x.HEAP_BASE + n for n in (4096, 8192, 12288))
LIMIT = 0x0CCCCCCCCCCCCCCC


def inspect(image):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    def decode(start):
        _, end = image.exact_fde(start)
        at = image.offset(start)
        rows = list(md.disasm(image.blob[at:at + end - start], start))
        assert rows[-1].address + rows[-1].size == end
        return {i.address: i for i in rows}

    assert image.exact_fde(ENTRY) == (ENTRY, END)
    assert image.relative()[0x64E6A30] == ENTRY
    for start, call, tag in [(0x283cc50, 0x283cd48, 0x283cdc1),
                             (0x285eb90, 0x285ed03, 0x285ed8b)]:
        rows = decode(start)
        i = rows[call]
        assert i.mnemonic == 'call' and i.operands[0].mem.base == cs.x86.X86_REG_RIP
        assert call + i.size + i.disp == 0x64E6A30
        assert (rows[tag].mnemonic, rows[tag].op_str) == ('cmp', 'al, 6')
        print(f'{start:#x} {call:#x} {i.mnemonic} {i.op_str} -> 0x64e6a30 -> {ENTRY:#x}, {tag:#x} cmp al, 6')
    rows = decode(ENTRY)
    print(f'FDE [{ENTRY:#x},{END:#x}) {END-ENTRY} bytes')
    calls = []
    for pc, i in rows.items():
        if i.mnemonic == 'call':
            dest = i.operands[0].imm
            image.exact_fde(dest)
            calls.append(dest)
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in rows
        if i.mnemonic in ('call', 'jae', 'jbe', 'jno', 'movabs') or (
                i.mnemonic == 'mov' and i.op_str.startswith(('byte ptr', 'word ptr'))):
            print(f'{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
    assert calls == [TREE, FLAT, REPORT, VOTE, VOTE]
    return set(rows)


def interpret(image, row, tree, patches=None):
    action, reply = row[:96], row[107:]
    bound, finished, reported, fill = struct.unpack_from('<QBBB', row, 96)
    m = x.Machine(image, patches)
    mem = m.memory
    mem.put_bytes(ACTION, action)
    mem.put_bytes(OUT - 8, bytes([fill]) * 120)
    mem.write(OWNER + 0x1d0, 8, bound)
    mem.write(OWNER + 0x160, 8, (1 << 63) if tree else 0)
    mem.write(OWNER + 0x168, 8, 0 if tree == 'empty' else 16)
    trace = []

    def lookup(cpu):
        trace.append('F')
        r = cpu.regs
        if tree:
            assert mem.bytes_at(r[x.RCX], 64) == action[8:72]
            mem.write(r[x.RDI], 1, 1 - finished)
        else:
            assert r[x.RDI] == OWNER + 0x160
            assert mem.bytes_at(r[x.RSI], 64) == action[8:72]
            r[x.RAX] = 1 - finished

    def tracker(cpu, vote):
        trace.append('V' if vote else 'R')
        r = cpu.regs
        owner, key, payload = (x.RSI, x.RDX, x.RCX) if vote else (x.RDI, x.RSI, x.RDX)
        assert r[owner] == OWNER + 0x18
        assert mem.bytes_at(r[key], 64) == action[8:72]
        assert mem.bytes_at(r[payload], 28) == action[:8] + action[72:92]
        if vote:
            assert (r[x.R8], r[x.R9], mem.read(r[x.RSP] + 8, 8)) == (11, 22, 33)
            mem.put_bytes(r[x.RDI], reply)
        else:
            r[x.RAX] = reported

    m.calls = {TREE if tree else FLAT: lookup, REPORT: lambda c: tracker(c, False),
               VOTE: lambda c: tracker(c, True)}
    result = m.run(ENTRY, {x.RDI: OUT, x.RSI: OWNER, x.RDX: ACTION,
                           x.RCX: 11, x.R8: 22, x.R9: 33})
    assert result == OUT
    assert mem.bytes_at(OUT - 8, 8) == mem.bytes_at(OUT + 104, 8) == bytes([fill]) * 8
    if tree == 'empty':
        assert trace == ['V'] and not finished
        trace.insert(0, 'F')  # inline null root performed the lookup
    return ''.join(trace).ljust(3).encode() + mem.bytes_at(OUT, 104), m.seen


def main():
    if not __debug__ or Path.cwd() != ROOT:
        raise SystemExit("Run from repository root with assertions enabled")
    image = x.load_image(expected=SHA)
    print('RE-011 #3917', SHA, 'capstone', cs.__version__)
    pcs = inspect(image)
    target = Path('work/b6target')
    subprocess.run('cargo +1.95.0 build --locked --offline -j2 --manifest-path src/bridge/Cargo.toml --target-dir work/b6target'.split(), check=True)
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', HERE/'probe.rs', '--extern',
                    f'bridge={target}/debug/libbridge.rlib', '-L', f'dependency={target}/debug/deps',
                    '-o', target/'probe'], check=True)
    cases = []
    for fill in (0xa5, 0x5a):
        for name, amount, block, tag, finished, reported, tree, marker in [
            ('amount', LIMIT, 7, 5, 0, 0, False, 0),
            ('max', 2**64-1, 9, 0, 0, 0, False, 0),
            ('event', LIMIT-1, 7, 5, 0, 0, False, 0),
            ('equal', 1, 8, 0, 0, 0, False, 0),
            ('below', 1, 7, 0, 0, 0, False, 0),
            ('flat', LIMIT-1, 9, 0, 0, 0, False, 0),
            ('tree', 0, 2**64-1, 0, 0, 0, True, 6),
            ('empty', 2, 9, 0, 0, 0, 'empty', 0),
            ('reject-flat', 2, 9, 0, 1, 0, False, 0),
            ('reject-tree', 2, 9, 0, 1, 0, True, 0),
            ('late-flat', 2, 9, 0, 1, 1, False, 0),
            ('late-tree', 2, 9, 0, 1, 1, True, 6),
        ]:
            action = bytearray(range(96))
            struct.pack_into('<QQ', action, 0, amount, block)
            action[64] = tag
            reply = bytearray(reversed(range(96)))
            reply[56] = marker
            cases.append((name, bytes(action + struct.pack('<QBBB', 8, finished, reported, fill) + reply), tree))
    raw = subprocess.check_output([target/'probe'], input=b''.join(row for _, row, _ in cases))
    assert len(raw) == 107 * len(cases)
    seen = set()
    reference = bytearray()
    for idx, (name, row, tree) in enumerate(cases):
        expected, path = interpret(image, row, tree)
        seen.update(path)
        reference.extend(expected)
        actual = raw[idx*107:(idx+1)*107]
        assert expected == actual, (name, expected.hex(), actual.hex())
        if idx < 12:
            print(name, expected[:3].decode(), expected[3:7].hex(), expected[11:19].hex(), expected[67], 'equal')
        if idx in (3, 10):
            at, before, after = (0x44d648b, 0x76, 0x72) if idx == 3 else (0x44d65e3, 6, 5)
            assert image.blob[image.offset(at)] == before
            corrupt, _ = interpret(image, row, tree, {at: after})
            assert corrupt[3:] != actual[3:]
            print(f'rejected {at:#x} {before:02x}->{after:02x}', corrupt[3:5].hex(), corrupt[67])
    assert seen == pcs, pcs - seen
    print(len(cases), 'cases', len(seen), 'instruction addresses', len(raw), 'trace+image bytes')
    print('target', hashlib.sha256(reference).hexdigest(), 'Rust', hashlib.sha256(raw).hexdigest())


if __name__ == '__main__':
    main()
