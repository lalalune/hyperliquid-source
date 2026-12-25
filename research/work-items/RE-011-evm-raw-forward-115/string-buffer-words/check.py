"""Static #115 RPC string adapter and Rust projection."""
import ast
import hashlib
import pathlib
import subprocess
import sys
import tempfile

P = pathlib.Path
here = P(__file__).resolve().parent
node = P('artifacts/node/115/hl-node')
src = P('src/node115-raw-hex-decoder/src')
run = subprocess.check_output
image = node.read_bytes()


def inspect_target(ranges, caller, slots):
    digest = hashlib.sha256(image).hexdigest()
    assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    print('RE-011 #3922', digest, sys.version.split()[0])
    for tool in ['rustc', 'objdump', 'readelf']:
        print(run([tool, '--version'], text=True).splitlines()[0])
    frames = run(['readelf', '-wf', node], text=True)
    for start, end, expected in ranges:
        assert f'pc={start:016x}..{end:016x}' in frames
        raw = image[start-4096:end-4096]
        assert hashlib.sha256(raw).hexdigest() == expected
        print(hex(start), hex(end), expected)
        print(run(['objdump', '--insn-width=16', '-d', '-Mintel', f'--start-address={start}',
                   f'--stop-address={end}', node], text=True).split('>:\n', 1)[1])
    edge = image[caller-4096:caller-4091]
    assert edge[0] == 232 and caller+5+int.from_bytes(edge[1:], 'little', signed=True) == ranges[0][0]
    print(hex(caller), edge.hex())
    for row in run(['readelf', '-rW', node], text=True).splitlines():
        if 'R_X86_64_RELATIVE ' in row and int(row.split()[0], 16) in slots:
            print(row)
            assert slots.pop(int(row.split()[0], 16)) == int(row.split()[-1], 16)
    assert not slots


def build(probe, inputs):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        lib = tmp+'/libdecoder.rlib'
        for opt in ('0', '3'):
            flags = ['rustc', '--edition=2021', '-Copt-level='+opt]
            run(flags+['--crate-type=rlib', '--crate-name=node115_raw_hex_decoder',
                       src/'lib.rs', '-o', lib])
            run(flags+[probe, '--extern', 'node115_raw_hex_decoder='+lib, '-o', tmp+'/probe'])
            rows = run([tmp+'/probe'], input='\n'.join(inputs)+'\n', text=True).splitlines()
            assert len(rows) == len(inputs)
            print('opt', opt, 'rows', len(rows))
            yield rows


if __name__ == '__main__':
    inspect_target([(0x16ef310, 0x16ef446, 'c42e1b350b081464ffee1737b237cdcfacfb7abe47e02577733f68a0775aa352')],
                   0x1702f17, {0x64e1e50: 0x167afd0, 0x64df8c0: 0x64040e8,
                               0x64df8c8: 0x64040c0, 0x64e0910: 0x5c54c30})
    table = image[0x46d50c:0x46d60c]
    strings = [b'', b'0x', b'0X', b'f', b'xyz', b'0xdeadBEEF']
    strings += [b'0x'+b'a'*i+bytes([c])+b'F'*(65-i)
                for i in (0, 1, 31, 32, 64, 65) for c in range(256)]
    vectors = [(cap, p, n) for cap in (0, 1, 8, 16, 256)
               for n in range(cap+1) for p in (0x1000, 0x1001)]
    inputs = ['s'+s.hex() for s in strings]+['%d %d %d' % v for v in vectors]
    for rows in build(here/'probe.rs', inputs):
        for s, row in zip(strings, rows):
            payload, words = row.split('|')
            digits = s.removeprefix(b'0x').translate(table)
            if len(s) % 2 or 255 in digits:
                assert not payload and words == '[0, 99, 93, 94]'
            elif not digits:
                assert not payload and ast.literal_eval(words) == [0x6403fc0, 1, 0, 0]
            else:
                assert bytes.fromhex(payload) == bytes(a*16+b for a,b in zip(digits[::2],digits[1::2]))
                assert ast.literal_eval(words) in ([0x64040e8,0,len(digits)//2,1],
                                                    [0x64040c0,1,len(digits)//2,1])
        for (cap,p,n), row in zip(vectors, rows[len(strings):]):
            out, meta = map(ast.literal_eval, row.split('|'))
            assert meta == ([p,cap,1] if n < cap else [0]*3)
            if n < cap:
                assert out == [0x6404008,p,n,88]
            elif cap:
                assert out == [[0x64040e8,0x64040c0][p%2], p, cap, p+(p%2==0)]
            else:
                assert out == [0x6403fc0,1,0,0]
        assert rows[2] != '|[0, 99, 0, 0]'
        assert ast.literal_eval(rows[len(strings)+4].split('|')[0])[3] != 4096
        print('strings',len(strings),'vectors',len(vectors),'rejected cleared tail and missing tag')
        print(*rows[:6], *rows[len(strings):len(strings)+6], sep='\n')
