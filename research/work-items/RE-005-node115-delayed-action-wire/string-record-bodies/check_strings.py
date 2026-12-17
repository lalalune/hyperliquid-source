"""Compare successful writes to retained digests and the prior static model."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'wei-record-dispatch'))
import check as elf
from check import arm, binary, code, digest, extents, ref, show


def evidence(va):
    end = extents[va]
    print('FDE', hex(va), hex(end), digest(binary[va-4096:end-4096]))
    for i in code(va, end):
        if va == 0x25e8bf0:
            if i.address < 0x25e8ce9:
                show(i)
        elif va == 0x226a340:
            if i.address < 0x226a369:
                show(i)
        elif ('[r15' in i.op_str or i.mnemonic == 'call' or i.address < va+48
              or 0x240af30 <= i.address <= 0x240afd0 or 0x24101f0 <= i.address <= 0x2410252):
            show(i)


def compare(probe, idx, literal, body):
    key, variant = arm(idx, literal, body)
    evidence(body)
    saved = {c['k']: row for c, row in elf.samples(body)}
    stream = ref.Stream(f're015-signed-action-{body:x}')
    inputs, cases = [], []
    for k in range(600):
        c = ref.sa_make_case(stream, body, k)
        if c['fault'] is not None:
            continue
        st = c['st'][:66 if idx == 51 else 65]
        record = (134+idx).to_bytes(8, 'little') + st
        pos = int.from_bytes(st[8:16], 'little') - ref.STR_AT
        length = int.from_bytes(st[16:24], 'little')
        pool = c['strs'][:pos+length]
        mode = 'map' if c['map'] else 'array'
        for data in (record, record[:8]+bytes(8)+record[16:],
                     record[:24]+(length+1).to_bytes(8, 'little')+record[32:]):
            inputs.append(f"{mode} {c['prefix'].hex()} {data.hex()} {pool.hex()}\n")
        cases.append((c, length))
    results = subprocess.check_output([probe], input=''.join(inputs), text=True).splitlines()
    assert len(results) == 3*len(cases)
    all_outputs = hashlib.sha256()
    matched = 0
    for n, (c, length) in enumerate(cases):
        actual, zero_cap, overrun = results[3*n:3*n+3]
        assert actual == zero_cap and overrun == 'rejected'
        out = bytes.fromhex(actual)
        expected = ref.sa_model(dict(c, tag=key, variant=variant))[0]
        assert out == expected
        all_outputs.update(len(out).to_bytes(8, 'little')+out)
        k = c['k']
        if k in saved:
            def prefix(tag, name):
                return (c['prefix'] + out[len(c['prefix']):len(c['prefix'])+1]
                        + (ref.mp_str(tag) if c['map'] else b'') + ref.mp_str(name))
            canonical = prefix(key, variant)
            assert out.startswith(canonical)
            restored = prefix(c['tag'], c['variant']) + out[len(canonical):]
            assert digest(restored) == saved[k]['out_sha256'] and len(restored) == int(saved[k]['out_len'])
            print(idx, k, saved[k]['mode'], 'string', length, 'encoded', len(out),
                  'restored', digest(restored))
            matched += 1
    assert matched == len(saved)
    print('slot', idx, 'canonical model matches / zero capacity unchanged / overrun rejected',
          len(cases), 'saved digests', matched, 'framed outputs', all_outputs.hexdigest())


if __name__ == '__main__':
    evidence(0x25e8bf0)
    evidence(0x226a340)
    with tempfile.TemporaryDirectory() as tmp:
        elf.packet = here
        probe = elf.compile_probe(tmp)
        compare(probe, 53, b'convertToMultiSigUser', 0x2410010)
        compare(probe, 51, b'usdClassTransfer', 0x240ad50)
