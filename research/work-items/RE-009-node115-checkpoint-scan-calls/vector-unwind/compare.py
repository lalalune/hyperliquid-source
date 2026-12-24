"""Static placement of checkpoint cleanup glue using retained Linux linker records."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, 'tools')
from x86_115 import Image, BINARY, SHA256

if not __debug__:
    raise RuntimeError("checks require assertions")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def capture():
    blob = BINARY.read_bytes()
    assert digest(blob) == SHA256
    print("RE-009 #3910 Linux x86-64 node #115", SHA256)
    image = Image(blob)
    assert image.relative()[0x64df4a0] == 0x635de30
    print("sdallocx RELATIVE 0x64df4a0 -> 0x635de30")
    return image


def read(image, va, length):
    p = image.offset(va)
    return image.blob[p:p+length]


def body(image, va):
    _, end = image.exact_fde(va)
    return read(image, va, end-va)


def resolve(code, va, off):
    return va + off + 4 + struct.unpack_from('<i', code, off)[0]


def call(image, site, target):
    raw = read(image, site, 5)
    assert raw[0] == 0xe8 and resolve(raw, site, 1) == target
    print(hex(site), raw.hex(), "->", hex(target))


def build(path):
    image = Image(path.read_bytes())
    rows = subprocess.check_output(['nm', '-S', path], text=True).splitlines()
    symbols = {r[3]: (int(r[0], 16), int(r[1], 16))
               for line in rows if len(r := line.split()) == 4}
    relas = {}
    for line in subprocess.check_output(['readelf', '-Wr', path], text=True).splitlines():
        if line.startswith("Relocation section"):
            in_text = "'.rela.text'" in line
        elif line.startswith('0') and in_text:
            fields = line.split()
            relas[int(fields[0], 16)] = fields[2:]
    return image, symbols, relas


def extract(build_info, key):
    image, symbols, relas = build_info
    [(name, (va, size))] = [(n, pair) for n, pair in symbols.items()
                            if n.startswith('_ZN') and key in n]
    code = body(image, va)
    assert len(code) == size
    print(name, hex(va), size, digest(code))
    return code, {p-va: r for p, r in relas.items() if va <= p < va+size}, va


def check_free(image, raw, va, off, row):
    kind, symva, name, sign, addend = row
    assert (kind, name, sign, addend) == ('R_X86_64_GOTPCREL', '_rjem_sdallocx', '-', '4')
    slot = resolve(raw, va, off)
    assert image.relative()[slot] == int(symva, 16)
    return 0x64df4a0


def compare(image, target, raw, fields):
    actual = body(image, target)
    assert len(actual) == len(raw)
    placed = bytearray(raw)
    for off, dest in fields.items():
        struct.pack_into('<i', placed, off, dest-target-off-4)
    assert placed == actual
    print(hex(target), hex(target+len(raw)), digest(actual),
          "raw", sum(a == b for a,b in zip(actual, raw)), "/", len(raw),
          "placed", len(raw), "fields", [(hex(k), hex(v)) for k,v in fields.items()])
    print("source", raw.hex(), "target", actual.hex())
    for pos in range(len(actual)):
        placed[pos] ^= 1
        assert placed != actual
        placed[pos] ^= 1
    print("single-bit discrepancies rejected", len(actual))


def main(out):
    node = capture()
    scans = [
        (0x25d3f20, 3467, 0x25d41f7, 0x25d4c5c, 0x25f8fd0, 0x25fa380),
        (0x59ffa30, 3467, 0x59ffd07, 0x5a0076c, 0x5a3ce60, 0x5a51480),
        (0x4468e30, 2960, 0x44690d5, 0x4469971, 0x44ddae0, 0x44e2d50),
    ]
    for start, length, push, site, hits, paths in scans:
        assert len(body(node, start)) == length and start < push < site < start+length-18
        stack = 0x68 if length == 2960 else 0x60
        stores = read(node, push, 39)
        print("append", hex(push), stores.hex())
        assert stores[:5] == bytes.fromhex('488b4424') + bytes([stack+8])
        assert stores[8:12] == bytes.fromhex('48c1e105')
        assert stores[26:31] == bytes.fromhex('4c896c0818')
        assert stores[-5:] == bytes.fromhex('4c897424') + bytes([stack+16])
        args = read(node, site-5, 23)
        print("landing", hex(site-5), args.hex())
        assert args[:5] == bytes.fromhex('488d7c24') + bytes([stack])
        assert args[10:18] == bytes.fromhex('488dbc2490000000')
        call(node, site, hits)
        call(node, site+13, paths)
    control, a, b = [build(out / name) for name in ('default', 'a', 'b')]
    for key, index, size in [('ptr79drop_in_place', 4, 120), ('ptr65drop_in_place', 5, 124)]:
        raw, relas, va = extract(a, key)
        assert (raw, relas, va) == extract(b, key)
        assert len(raw) == size and len(relas) == 2
        assert len(extract(control, key)[0]) != size
        fields = {p: check_free(a[0], raw, va, p, row) for p,row in relas.items()}
        for scan in scans:
            compare(node, scan[index], raw, fields)


if __name__ == '__main__':
    main(Path(sys.argv[1]))
