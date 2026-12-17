"""Offline typed dispatch and independent descriptor checks for RE-005."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / 'wei-record-dispatch'))
import check as elf
from check import binary, digest, ref


def trace(body):
    for va in (0x2bcbbf0, body):
        end = elf.extents[va]
        print('FDE', hex(va), hex(end), digest(binary[va-4096:end-4096]))
        for i in elf.code(va, end):
            if va == body or i.address < va + 48:
                print(hex(i.address), i.bytes.hex(), i.mnemonic, *i.op_str.split())
                if i.mnemonic == 'lea' and '[rip' in i.op_str:
                    addr = i.address + i.size + i.operands[1].mem.disp
                    print('literal window', hex(addr), binary[addr:addr+16])


def compare(probe, slot, literal, body, count):
    key, name = elf.arm(slot, literal, body)
    saved = {c['k']: row for c, row in elf.samples(body)}
    stream = ref.Stream(f're015-signed-action-{body:x}')
    lines, cases = [], []
    for k in range(600):
        c = ref.sa_make_case(stream, body, k)
        if c['fault'] is not None:
            continue
        record = (134+slot).to_bytes(8, 'little') + c['st'][:24*count+41]
        pool = c['strs']
        mode = 'map' if c['map'] else 'array'
        bad = []
        ends = []
        for at in range(16, 16+count*24, 24):
            pos = int.from_bytes(record[at:at+8], 'little') - ref.STR_AT
            ends.append(pos + int.from_bytes(record[at+8:at+16], 'little'))
            size = (len(pool)-pos+1).to_bytes(8, 'little')
            bad.append(record[:at+8] + size + record[at+16:])
        swapped = record[:8]+record[32:56]+record[8:32]+record[56:]
        for data in [record, swapped, *bad]:
            lines.append(f"{mode} {c['prefix'].hex()} {data.hex()} {pool[:max(ends)].hex()}\n")
        cases.append(c)
    results = subprocess.check_output([probe], input=''.join(lines), text=True).splitlines()
    assert len(results) == len(lines)
    outputs = hashlib.sha256()
    changed = 0
    for n, c in enumerate(cases):
        start = n*(count+2)
        actual, swap, *bad = results[start:start+count+2]
        assert bad == ['rejected'] * count
        out = bytes.fromhex(actual)
        case = dict(c, tag=key, variant=name)
        assert out == ref.sa_model(case)[0]
        st = c['st']
        assert bytes.fromhex(swap) == ref.sa_model(dict(case, st=st[24:48]+st[:24]+st[48:]))[0]
        changed += actual != swap
        if actual == swap:
            print("unchanged swap", slot, c["k"], digest(out))
        outputs.update(len(out).to_bytes(8, 'little')+out)
        k = c['k']
        if k in saved:
            row = saved.pop(k)
            def header(tag, variant):
                return (ref.mp_str(tag) if c['map'] else b'') + ref.mp_str(variant)
            p = len(c['prefix']) + 1
            h = header(key, name)
            assert out[p:].startswith(h)
            restored = out[:p]+header(c['tag'], c['variant'])+out[p+len(h):]
            assert digest(restored) == row['out_sha256'] and len(restored) == int(row['out_len'])
            print(slot, k, row['mode'], len(out), 'restored', digest(restored))
    assert not saved and changed
    print('slot', slot, 'canonical and swap matches each', len(cases), 'swaps changing bytes',
          changed, 'span rejections', count*len(cases), 'framed SHA256', outputs.hexdigest())


def run(body, count, arms):
    trace(body)
    with tempfile.TemporaryDirectory() as tmp:
        elf.packet = root / 'string-record-bodies'
        probe = elf.compile_probe(tmp)
        for slot, literal in arms:
            compare(probe, slot, literal, body, count)


if __name__ == '__main__':
    run(0x2412830, 2, [(40, b'usdSend'), (48, b'withdraw3')])
