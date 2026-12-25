"""Rebuild the anyhow 1.0.86 + hyper 0.14.16 probe and extract object_drop::<hyper::Error> (needs the crates.io registry cache).

Usage: python3 extract.py OUT_DIR   (OUT_DIR must not exist; writes bodies.bin and probe.json here)
"""
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEYS = ['_ZN6anyhow5error11object_drop17h', '_ZN4core3ptr40drop_in_place$LT$hyper..error..Error$GT$17h']


class Object:
    def __init__(self, path):
        self.raw = raw = path.read_bytes()
        shoff, = struct.unpack_from("<Q", raw, 40)
        _, count, names = struct.unpack_from("<HHH", raw, 58)
        self.heads = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i * 64) for i in range(count)]
        self.names = [self.string(names, h[0]) for h in self.heads]
        self.symbols, self.relocations = [], {}
        for h in self.heads:
            rows = range(h[4], h[4] + h[5], 24)
            if h[1] == 2:
                for at in rows:
                    name, info, _, index, value, size = struct.unpack_from("<IBBHQQ", raw, at)
                    self.symbols.append((self.string(h[6], name), index, value, size))
            if h[1] == 4:
                self.relocations[h[7]] = [struct.unpack_from("<QQq", raw, at) for at in rows]

    def string(self, section, offset):
        at = self.heads[section][4] + offset
        return self.raw[at:self.raw.index(b"\0", at)].decode()

    def body(self, section):
        h = self.heads[section]
        return self.raw[h[4]:h[4] + h[5]]

    def relocs(self, section):
        out = []
        for offset, info, addend in self.relocations.get(section, []):
            sym = self.symbols[info >> 32]
            out.append(dict(offset=offset, type=info & 0xffffffff, symbol=sym[0] or self.names[sym[1]], addend=addend))
        return out


def main(out):
    out = Path(out)
    if out.exists():
        raise SystemExit('OUT_DIR must not exist')
    shutil.copytree(HERE / 'probe', out)
    toml = (out / 'Cargo.toml').read_text().replace('../../../../', str(HERE.parents[2]) + '/')
    (out / 'Cargo.toml').write_text(toml)
    env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(out / 'target'))
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '-q'], cwd=out, env=env, check=True)
    found = sorted((out / 'target/release/deps').glob('probe-*.probe.*-cgu.*.rcgu.o'))
    bodies, functions = b'', []
    for key in KEYS:
        hits = []
        for path in found:
            obj = Object(path)
            hits += [(path, obj, s) for s in obj.symbols if s[0].startswith(key) and s[3] and '.llvm.' not in s[0]]
        if not hits:
            raise SystemExit('symbol not found: ' + key)
        path, obj, sym = hits[0]
        body = obj.body(sym[1])[sym[2]:sym[2] + sym[3]]
        functions.append(dict(symbol=sym[0], object=path.name.split('.', 1)[1], offset=len(bodies), length=len(body),
                              relocations=obj.relocs(sym[1])))
        bodies += body
    (HERE / 'bodies.bin').write_bytes(bodies)
    (HERE / 'probe.json').write_text(json.dumps(dict(functions=functions), indent=1) + chr(10))
    print('extracted %d functions (%d B)' % (len(functions), len(bodies)))


if __name__ == '__main__':
    main(sys.argv[1])
