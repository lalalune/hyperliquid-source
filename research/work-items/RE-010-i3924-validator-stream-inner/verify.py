"""RE-010 #3924: rebuild the validator_l1_stream inner handler source and compare it with node #115.

  verify.py           rebuild twice (cargo +1.95.0 --offline --locked, empty CARGO_HOME) and compare

This is a partial result. No byte window is claimed. For each of the three node FDEs the script finds
the rebuilt function and requires the documented state:
  * rebuilt 693 B, node 712 B;
  * with rip displacements and rel32 branch targets masked, the instruction streams differ only
    by the node's four-instruction drop of the rate string after the vote call (RESIDUAL below).
Single-bit corruption controls flip one node byte at each decoded instruction start in a copy of the
target body and require the comparison to fail (no false acceptance).
"""
import hashlib, json, os, re, struct, subprocess, sys, tempfile
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RUSTFLAGS = '-Clink-arg=-Wl,--emit-relocs -Clink-arg=-Wl,--no-relax -Awarnings'
REBUILT_SIZE = 693
RESIDUAL = ['mov rsi, qword ptr [rsp]', 'test rsi, rsi', 'je L', 'mov rdi, r12']


def require(ok, msg):
    if not ok:
        raise SystemExit('FAIL: ' + msg)


def sections(b):
    shoff, = struct.unpack_from('<Q', b, 40)
    shn, six = struct.unpack_from('<HH', b, 60)
    sh = [struct.unpack_from('<IIQQQQIIQQ', b, shoff + 64 * i) for i in range(shn)]
    name = lambda o: b[o:b.find(b'\0', o)].decode()
    return {name(sh[six][4] + s[0]): s for s in sh}, sh


def read(b, va, n):
    sec, _ = sections(b)
    for s in sec.values():
        if s[2] & 2 and s[1] != 8 and s[3] <= va and va + n <= s[3] + s[5]:
            return b[s[4] + va - s[3]:s[4] + va - s[3] + n]
    raise SystemExit('FAIL: unmapped %#x' % va)


def fdes(b):
    sec, _ = sections(b)
    h = sec['.eh_frame_hdr']
    n, = struct.unpack_from('<I', b, h[4] + 8)
    out = {}
    for i in range(n):
        a, f = struct.unpack_from('<ii', b, h[4] + 12 + 8 * i)
        out[h[3] + a] = struct.unpack('<I', read(b, h[3] + f + 12, 4))[0]
    return out


def funcs(b):
    sec, sh = sections(b)
    s = sec['.symtab']
    st = sh[s[6]][4]
    out = {}
    for i in range(s[5] // 24):
        n, info, _, shx, val, size = struct.unpack_from('<IBBHQQ', b, s[4] + 24 * i)
        if info & 15 == 2 and size:
            out[b[st + n:b.find(b'\0', st + n)].decode()] = (val, size)
    return out


def norm(code, va):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out, end = [], va
    for i in md.disasm(code, va):
        t = (i.mnemonic + ' ' + i.op_str).strip()
        t = re.sub(r'\[rip [+-] 0x[0-9a-f]+\]', '[rip+D]', t)
        if i.mnemonic[0] in 'jc' and re.fullmatch(r'0x[0-9a-f]+', i.op_str):
            t = i.mnemonic + ' L'
        out.append(t)
        end = i.address + i.size
    require(end == va + len(code), 'undecodable bytes at %#x' % end)
    return out


def residual(target, mine):
    """Lines only in the node minus lines only in the rebuild, by an LCS alignment."""
    n, m = len(target), len(mine)
    L = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        for j in range(m - 1, -1, -1):
            L[i][j] = L[i + 1][j + 1] + 1 if target[i] == mine[j] else max(L[i + 1][j], L[i][j + 1])
    i = j = 0
    only_t, only_m = [], []
    while i < n and j < m:
        if target[i] == mine[j]:
            i, j = i + 1, j + 1
        elif L[i + 1][j] >= L[i][j + 1]:
            only_t.append(target[i]); i += 1
        else:
            only_m.append(mine[j]); j += 1
    return only_t + target[i:], only_m + mine[j:]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as temp:
        home = Path(temp, 'cargo-home'); home.mkdir()
        env = dict(os.environ, RUSTFLAGS=RUSTFLAGS, CARGO_TARGET_DIR=str(Path(temp, 't')), CARGO_HOME=str(home))
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--quiet',
                        '--target', 'x86_64-unknown-linux-gnu'], check=True, cwd=HERE / 'crate', env=env)
        return Path(temp, 't/x86_64-unknown-linux-gnu/release/stream').read_bytes()


def compare(node, fde, img, spec):
    syms = funcs(img)
    report = []
    for w in spec['windows']:
        start, end = int(w['start'], 16), int(w['end'], 16)
        require(fde.get(start) == end - start, 'node FDE %#x' % start)
        (name, (va, size)), = [(k, v) for k, v in syms.items() if re.search(w['symbol'], k)]
        body = read(img, va, size)
        t, m = norm(read(node, start, end - start), start), norm(body, va)
        only_t, only_m = residual(t, m)
        report.append(dict(start=hex(start), node_size=end - start, rebuilt_size=size,
                           rebuilt_sha256=hashlib.sha256(body).hexdigest(),
                           node_only=only_t, rebuilt_only=only_m))
    return report


def main():
    require(hashlib.sha256(NODE.read_bytes()).hexdigest() == SHA, 'node #115 digest')
    node = NODE.read_bytes()
    fde = fdes(node)
    spec = json.loads((HERE / 'spec.json').read_text())
    first, second = build(), build()
    require(hashlib.sha256(first).digest() == hashlib.sha256(second).digest(), 'two rebuilds differ')
    print('two offline rebuilds identical: sha256', hashlib.sha256(first).hexdigest())
    report = compare(node, fde, first, spec)
    for r in report:
        print('%s node %d B, rebuilt %d B (%s), node-only %s, rebuilt-only %s' % (
            r['start'], r['node_size'], r['rebuilt_size'], r['rebuilt_sha256'][:16], r['node_only'], r['rebuilt_only']))
        require(r['rebuilt_size'] == REBUILT_SIZE and r['node_only'] == RESIDUAL and not r['rebuilt_only'],
                'documented residual changed at %s' % r['start'])
    # Corruption controls: one flipped bit per instruction start must change the comparison.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    syms = funcs(first)
    flips = 0
    for w in spec['windows']:
        start, end = int(w['start'], 16), int(w['end'], 16)
        code = read(node, start, end - start)
        (va, size), = [v for k, v in syms.items() if re.search(w['symbol'], k)]
        mine = norm(read(first, va, size), va)
        for ins in md.disasm(code, start):
            bad = bytearray(code); bad[ins.address - start] ^= 1
            try:
                t = norm(bytes(bad), start)
            except SystemExit:
                flips += 1
                continue
            only_t, only_m = residual(t, mine)
            require((only_t, only_m) != (RESIDUAL, []), 'corruption at %#x accepted' % ins.address)
            flips += 1
    print('OK: 3 FDEs at the documented 693/712 B residual; %d single-bit corruptions rejected' % flips)


if __name__ == '__main__':
    main()
