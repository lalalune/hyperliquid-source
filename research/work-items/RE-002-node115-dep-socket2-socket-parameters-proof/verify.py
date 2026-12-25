"""Static placement of the socket option diagnostics in Hyper's connect."""
import hashlib
import io
import json
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PROBE = HERE.parent / 'RE-002-i3929-elf-http-read'
PATCH = HERE.parent / 'RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch'
FILE = b'z_forks/hyper-fork/src/client/connect/http.rs'
BASE = 0x2e7db50
# Linux option, patched line, method, warning stem
OPTIONS = [(9, 648, 'tcp_keepalive', 'keepalive'),
           (2, 681, 'reuseaddr', 'reuse_address'),
           (7, 687, 'send_buffer_size', 'buffer_size'),
           (8, 693, 'recv_buffer_size', 'recv_buffer_size')]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source(archive):
    assert digest(archive) == 'b7ec3e62bdc98a2f0393a5048e4c30ef659440ea6e0e572965103e72bd836f55'
    patch = PATCH.read_bytes()
    assert digest(patch) == 'cef3188dc8d132fdb078c35edbad164887129a3e0455a9b2ba19b5ea849e18c0'
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar, tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'http.rs'
        path.write_bytes(tar.extractfile('hyper-0.14.16/src/client/connect/http.rs').read())
        subprocess.run(['patch', '-s', '--fuzz=0', 'http.rs'], cwd=tmp, check=True,
                       input=patch[patch.index(b'--- a/src/client/connect/http.rs'):])
        assert digest(path.read_bytes()) == '10722112f82edf4f14e903bd830a7ba43c16151006b5498e3b5cdd217f20343c'
        lines = path.read_text().splitlines()
        for _, n, method, stem in OPTIONS:
            assert 'socket.set_' + method + '(' in lines[n-2]
            assert lines[n-1] == ' '*12 + 'warn!("tcp set_' + stem + ' error: {}", e);'
        print('patched source verified', digest(path.read_bytes()))


def one(items):
    value, = items
    return value


def check(data, predictions):
    for off, expected in predictions.items():
        if data[off:off+4] != expected:
            raise ValueError(off)


def main():
    if not __debug__:
        raise RuntimeError('run without -O')
    if len(sys.argv) > 1:
        source(Path(sys.argv[1]).read_bytes())
    blob = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    assert digest(blob) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    print('node115', digest(blob))
    elf = ELFFile(io.BytesIO(blob))
    ro = elf.get_section_by_name('.rodata')
    strings = ro.data()
    rel = elf.get_section_by_name('.data.rel.ro')
    data = elf.get_section_by_name('.data')
    dynamic = elf.get_section_by_name('.rela.dyn')
    entries = list(struct.iter_unpack('<QQq', dynamic.data()))
    pointers = {p: s for p, typ, s in entries if typ == 8}
    dynsym = elf.get_section(dynamic['sh_link'])
    slot = one(p for p, typ, s in entries if typ & 0xffffffff == 6
               and dynsym.get_symbol(typ >> 32).name == 'setsockopt')

    def read(sec, addr, length):
        off = addr - sec['sh_addr']
        assert 0 <= off <= sec['sh_size'] - length
        start = sec['sh_offset'] + off
        return blob[start:start+length]

    def unique(s):
        assert strings.count(s) == 1, s
        return ro['sh_addr'] + strings.index(s)

    def string_at(addr):
        n = int.from_bytes(read(rel, addr+8, 8), 'little')
        return read(ro, pointers[addr], n)

    def locations(n):
        return [p for p, s in pointers.items() if ro['sh_addr'] <= s
                <= ro['sh_addr'] + len(strings) - len(FILE)
                and read(ro, s, len(FILE)) == FILE
                and rel['sh_addr'] <= p < rel['sh_addr'] + rel['sh_size']
                and read(rel, p+8, 16) == struct.pack('<QII', len(FILE), n, 13)]

    def event(n):
        name = b'event ' + FILE + b':' + str(n).encode()
        addr = unique(name)
        meta = one(p-16 for p, s in pointers.items() if s == addr)
        assert read(rel, meta, 16) == struct.pack('<QII', 3, 1, n)
        assert string_at(meta+16) == name and string_at(meta+96) == FILE
        assert string_at(meta+32) == string_at(meta+80) == b'hyper::client::connect::http'
        assert string_at(pointers[meta+48]) == b'message'
        assert read(rel, meta+56, 8) == struct.pack('<Q', 1)
        site = pointers[meta+64]
        assert pointers[site] == meta and read(data, site, 24) == bytes(16)+b'\xff'+bytes(7)
        return meta, site, one(locations(n))

    raw = (PROBE / 'records.json').read_bytes()
    assert digest(raw) == 'f4792dc3b878303e84bf6e7c286dae0585a0d8a2dd52ea03d50d9c6c8df23119'
    row = one(r for r in json.loads(raw)['records'] if r['start'] == BASE)
    fde = row['fde']
    size, cie, pc, length, aug, lsda = struct.unpack('<IIiIBi', read(elf.get_section_by_name('.eh_frame'), fde, 21))
    assert (size, fde+4-cie, fde+8+pc, length, aug, fde+17+lsda) == (
        84, 0x103d604, BASE, 3229, 4, 0x28c4ec)
    target = read(elf.get_section_by_name('.text'), BASE, length)
    start = row['source_offset']
    obj = (PROBE / 'bodies.bin').read_bytes()[start:start+length]
    assert digest(obj) == row['source_body_sha256']
    fields = {r['offset']: r for r in row['relocations']}
    mask = {o+i for o in fields for i in range(4)}
    delta = {i for i, (a, b) in enumerate(zip(obj, target)) if a != b}
    assert len(mask) == 488 and len(delta) == 482 and delta <= mask
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(target, BASE))
    index = {i.address: k for k, i in enumerate(ins)}
    assert sum(i.size for i in ins) == length
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in index
    rip = {i.address-BASE+i.disp_offset: k for k, i in enumerate(ins)
           if i.disp_size == 4 and any(o.type == cs.CS_OP_MEM and
           o.mem.base == cs.x86.X86_REG_RIP for o in i.operands)}
    print('FDE', hex(fde), hex(BASE), length, 'instructions', len(ins), 'setsockopt', hex(slot))
    predictions = {}

    def predict(off, addr):
        r = fields[off]
        assert off in rip and r['kind'] == 2 and r['width'] == 4 and off not in predictions
        value = struct.pack('<i', addr + r['addend'] - BASE - off)
        predictions[off] = value
        print(f"PC32 +{off} A={r['addend']} S={addr:#x} predicted={value.hex()} actual={target[off:off+4].hex()}")

    calls = sorted(o for o, r in fields.items() if r['symbol'] == 'setsockopt')
    assert len(calls) == 4
    sites = []
    for off, (opt, n, method, stem) in zip(calls, OPTIONS):
        k = rip[off]
        call = ins[k]
        assert call.mnemonic == 'call' and call.address + call.size + call.disp == slot
        args = [i.op_str for i in ins[k-5:k] if i.mnemonic == 'mov']
        assert all(x in args for x in ['esi, 1', f'edx, {opt}', 'r8d, 4'])
        cmp, jump = ins[k+1:k+3]
        assert cmp.mnemonic == 'cmp' and cmp.op_str == 'eax, -1'
        assert jump.mnemonic == ('je' if opt == 9 else 'jne')
        fail = index[jump.operands[0].imm] if opt == 9 else k+3
        if opt in (7, 8):
            assert [('mov', 'ecx, 0xffffffff'), ('cmp', 'rax, rcx'), ('cmovb', 'rcx, rax')] in [
                [(i.mnemonic, i.op_str) for i in ins[j:j+3]] for j in range(k-12, k-5)]
        meta, site, loc = event(n)
        sites.append(site)
        print(method, 'line', n, 'opt', opt, 'call', hex(call.address), 'fail', hex(ins[fail].address),
              'meta/site/location', hex(meta), hex(site), hex(loc))
        interest = min(o for o, r in fields.items() if r['symbol'].find('__CALLSITE') >= 0
                       and r['addend'] == 12 and rip[o] >= fail)
        gate = rip[interest]
        assert 0 < gate-fail < 16 and ins[gate].mnemonic == 'movzx'
        assert ins[gate-1].mnemonic == 'ja'
        assert not any(i.group(cs.CS_GRP_JUMP) or i.mnemonic == 'ret'
                       for i in ins[fail:gate-1])
        assert ins[gate-2].op_str == 'rax, 3'
        group = sorted(o for o, r in fields.items() if r['symbol'] == fields[interest]['symbol'])
        assert [fields[o]['addend'] for o in group] == [12, -4, -4, -4]
        assert ins[rip[group[3]]+3].operands[0].imm == ins[rip[group[1]]].address
        for o in group:
            predict(o, site)
        # The zero field-count edge leads to the per-line cold Location.
        cold = ins[rip[group[2]]+3]
        assert cold.mnemonic == 'je'
        panic = index[cold.operands[0].imm]
        predict(one(o for o, j in rip.items() if j == panic+1), loc)
        msg = f'tcp set_{stem} error: '.encode()
        fmt = bytes([len(msg)]) + msg + b'\xc0\0'
        literal = min(o for o in fields if o > group[2] and fields[o]['kind'] == 2)
        predict(literal, unique(fmt))
    for text, count in [(b'tcp set_nonblocking error', 2), (b'tcp bind local error', 1)]:
        refs = sorted(o for o, r in fields.items() if r['symbol'].startswith('.rodata.') and o < 1300)
        for off in (refs[:2] if count == 2 else refs[2:]):
            predict(off, unique(text))
    assert len(predictions) == 27
    check(target, predictions)
    covered = {o+i for o in predictions for i in range(4)}
    print('fields', len(predictions), 'raw differences', len(delta), 'explained', len(delta & covered),
          'remaining', len(delta-covered), 'open fields', len(fields)-len(predictions))
    for name, off, value in [('flip PC32', interest, bytes([target[interest]^1])),
                             ('swap receive to send', interest, struct.pack('<i', sites[2]+12-BASE-interest))]:
        bad = bytearray(target)
        bad[off:off+len(value)] = value
        try:
            check(bad, predictions)
        except ValueError as err:
            assert err.args == (off,)
            print('rejected', name, off)
        else:
            raise AssertionError(name)


if __name__ == '__main__':
    main()
