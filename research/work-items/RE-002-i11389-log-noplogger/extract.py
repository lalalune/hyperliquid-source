"""Rebuild the log 0.4.28 NopLogger probe and extract its code and tables (needs the crates.io registry cache).

Usage: python3 extract.py OUT_DIR   (writes bodies.bin, tables.bin and probe.json next to this script)
"""
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FUNCS = ["7enabled", "3log", "5flush"]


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
            out.append(dict(offset=offset, type=info & 0xffffffff, symbol=self.symbols[info >> 32][0], addend=addend))
        return out


def main(out):
    out = Path(out)
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(HERE / "probe", out)
    env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=str(out / "target"))
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "-q"], cwd=out, env=env, check=True)
    deps = out / "target/release/deps"
    found = [p for p in sorted(deps.glob("probe-*.log-*-cgu.*.rcgu.o.rcgu.o"))
             if b"NopLogger" in p.read_bytes()]
    if len(found) != 1:
        raise SystemExit("expected one post-ThinLTO log object, found %d" % len(found))
    obj = Object(found[0])
    bodies, functions = b"", []
    for key in FUNCS:
        (sym,) = [s for s in obj.symbols if "NopLogger" in s[0] and key + "17h" in s[0] and s[3]]
        body = obj.body(sym[1])[sym[2]:sym[2] + sym[3]]
        functions.append(dict(symbol=sym[0], offset=len(bodies), length=len(body), relocations=obj.relocs(sym[1])))
        bodies += body
    tables, data = b"", []
    vt = [i for i, n in enumerate(obj.names) if n.startswith(".data.rel.ro.anon.")]
    lg = [i for i, n in enumerate(obj.names) if n.startswith(".data._ZN3log6LOGGER")]
    for index in vt + sorted(lg, key=lambda i: obj.names[i]):
        body = obj.body(index)
        data.append(dict(section=obj.names[index], offset=len(tables), length=len(body), relocations=obj.relocs(index)))
        tables += body
    (HERE / "bodies.bin").write_bytes(bodies)
    (HERE / "tables.bin").write_bytes(tables)
    doc = dict(object=found[0].name.split(".", 1)[1], functions=functions, data=data)
    (HERE / "probe.json").write_text(json.dumps(doc, indent=1) + "\n")
    print("extracted %d functions (%d B) and %d data sections (%d B)" % (len(functions), len(bodies), len(data), len(tables)))


if __name__ == "__main__":
    main(sys.argv[1])
