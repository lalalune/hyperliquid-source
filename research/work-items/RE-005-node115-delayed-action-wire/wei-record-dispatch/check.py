"""Static ELF joins and comparisons against retained RE-015 digests."""
import csv
import hashlib
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

import capstone
sys.path.insert(0, 'tools')
import re015_signed_action_rmp_115 as ref

packet = Path(__file__).resolve().parent
src = Path('src/node115-signed-action-four-field/src')
binary = ref.BINARY.read_bytes()
digest = lambda x: hashlib.sha256(x).hexdigest()
assert digest(binary) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-005 #115', digest(binary), platform.python_version(), 'capstone', capstone.__version__)
print(subprocess.check_output(['rustc', '-V'], text=True).strip())
image = ref.Image(binary)
extents = {f['start']: f['end'] for f in ref.fde_extents.eh_frame_records(binary)[1]}
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def code(start, end):
    data = binary[start-4096:end-4096]
    ins = list(cs.disasm(data, start))
    assert sum(i.size for i in ins) == len(data)
    return ins


def show(i):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


def arm(index, expected, target):
    table = 0x6095dc
    at = table + 4 * index
    entry = binary[at:at+4]
    start = table + int.from_bytes(entry, 'little', signed=True)
    print('slot', index, hex(at), entry.hex(), hex(start))
    ins = code(start, start+106)
    assert ins[0].op_str == 'rsi, 8' and ins[0].mnemonic == 'add'
    assert ins[-1].mnemonic == 'call' and ins[-1].operands[0].imm == target
    literals = []
    for i in ins:
        show(i)
    for j in (7, 10):
        ptr = ins[j]
        va = ptr.address + ptr.size + ptr.operands[1].mem.disp
        size = ins[j+2].operands[1].imm
        literals.append(binary[va:va+size])
        print(hex(va), size, literals[-1])
    assert literals == [b'type', expected]
    return literals


def compile_probe(tmp):
    lib = tmp + '/libwire.rlib'
    probe = tmp + '/probe'
    subprocess.run(['rustc', '--edition=2021', '-O', '--crate-type=rlib', '--crate-name=wire',
                    str(src/'lib.rs'), '-o', lib], check=True)
    subprocess.run(['rustc', '--edition=2021', '-O', str(packet/'probe.rs'),
                    '--extern', 'wire='+lib, '-o', probe], check=True)
    return probe


def samples(body):
    path = packet.parents[1]/'RE-015-signed-action-rmp-encoders-115/signed-action-cases-sample.tsv'
    with path.open() as file:
        rows = {int(r['case']): r for r in csv.DictReader(file, delimiter='\t')
                if int(r['body'], 16) == body and r['fault_call'] == '-'}
    stream = ref.Stream(f're015-signed-action-{body:x}')
    for k in range(max(rows)+1):
        c = ref.sa_make_case(stream, body, k)
        if k in rows:
            assert c['fault'] is None
            yield c, rows[k]


def header(mapping, key, name):
    return (b'\x85'+ref.mp_str(key) if mapping else b'\x95') + ref.mp_str(name)


def check():
    body = 0x2406120
    for va in (0x2755c50, 0x2bcbbf0, body):
        print('FDE', hex(va), hex(extents[va]), digest(binary[va-4096:extents[va]-4096]))
        for i in code(va, extents[va]):
            if i.address in (0x2755c61, 0x2755d03, 0x2755d56) or 0x2bcbbf0 <= i.address < 0x2bcbc1a or (
                va == body and ('[r15' in i.op_str or i.mnemonic == 'call' or i.address < 0x24061b3)):
                show(i)
    with tempfile.TemporaryDirectory() as tmp:
        probe = compile_probe(tmp)
        for idx, name in [(61, b'cWithdraw'), (62, b'cDeposit')]:
            key, literal = arm(idx, name, body)
            for c, row in samples(body):
                data = (idx+134).to_bytes(8,'little') + c['st'][:49]
                swapped = data[:40]+data[48:56]+data[40:48]+data[56:]
                lines = ''.join(row['mode']+' '+x.hex()+'\n' for x in (data, swapped))
                out, bad = [bytes.fromhex(x) for x in subprocess.check_output(
                    [probe], input=lines, text=True).splitlines()]
                h = header(c['map'], key, literal)
                assert out.startswith(h) and not out.startswith(header(c['map'], key, literal[:-1]))
                restored = c['prefix'] + header(c['map'], c['tag'], c['variant']) + out[len(h):]
                assert digest(restored) == row['out_sha256'] and len(restored) == int(row['out_len'])
                assert (out == bad) == (data == swapped)
                print(idx, c['k'], row['mode'], len(out), 'restored', digest(restored),
                      'short-name rejected, swap detected', out != bad)


if __name__ == '__main__':
    check()
