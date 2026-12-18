"""Offline corruption checks for a fresh #3914 ELF, not the captured node."""
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as v


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("accepted a changed linked reference")


def main():
    with tempfile.TemporaryDirectory() as td:
        pr = v.build(Path(td))
    original = (v.HERE / "body.bin").read_bytes()
    va, = [x for x, names in pr.names.items()
           if any("10retain_mut17h" in name and "closure" not in name for name in names)
           and pr.size[x] == len(original)
           and v.compare(pr.body(x), original, pr.rows(x))["relocation_qualified"]]
    body = pr.body(va)
    v.check_fresh(pr, va, body)
    print("linked", hex(va), v.digest(body))
    controls = 0
    for off in (116, 211, 387, 590):
        dest = va + off + 4 + v.struct.unpack_from("<i", body, off)[0]
        print("field", off, hex(dest), pr.names.get(dest, pr.got.get(dest)))
        for i in range(off, off + 4):
            bad = bytearray(body)
            bad[i] ^= 1
            section, = [s for s in pr.secs if s["name"] == ".text"]
            k = section["offset"] + va - section["address"] + i
            old = pr.data
            pr.data = bytearray(old)
            pr.data[k] ^= 1
            reject(v.check_fresh, pr, va, bytes(bad))
            pr.data = old
            controls += 1
        if off in v.HELPERS:
            code = bytearray(pr.body(dest))
            name, = pr.names[dest]
            fields = [(r["offset"], r["type"]) for r in pr.rows(dest)]
            reject(v.check_helper, off, name + "x", code, fields)
            reject(v.check_helper, off, name, code, fields[:-1])
            controls += 2
            mask = {i for pos, _ in fields for i in range(pos, pos + 4)}
            for i in set(range(len(code))) - mask:
                code[i] ^= 1
                reject(v.check_helper, off, name, code, fields)
                code[i] ^= 1
                controls += 1
    print("rejected", controls, "displacement, symbol, layout and helper-byte changes")


if __name__ == "__main__":
    main()
