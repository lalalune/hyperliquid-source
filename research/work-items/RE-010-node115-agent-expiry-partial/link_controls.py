"""Static #3914 controls for one locally built probe ELF. Never runs it."""
import json
from pathlib import Path
import struct
import sys

import verify as v


def reject(label, reason, operation):
    try:
        operation()
    except ValueError as error:
        if str(error) == reason:
            print("rejected", label, "-", reason)
            return
        raise
    raise AssertionError(label)


def main(path):
    image = Path(path).read_bytes()
    secs = v.sections(image)
    syms = v.symbols(image, secs)
    va, = [addr for addr, (name, _) in syms.items() if v.SYMBOL in name]
    body = v.read(image, secs, va, v.END - v.START)
    frozen = (v.HERE / "body.bin").read_bytes()
    recorded = (v.HERE / "records.json").read_bytes()

    # A single image is sufficient for these mutations. verify.py checks two clean builds.
    def check(trial, other=image):
        report = dict(json.loads(recorded), source_body_sha256=v.digest(trial))
        v.check_archive(trial, report, frozen, recorded, images=(image, other))

    check(body)
    print("caller", hex(va), v.digest(body))
    for field in (0x1b7, 0x296, 0x2e9, 0x31a, 0x320):
        dest = va + field + 4 + struct.unpack_from("<i", body, field)[0]
        print("field", hex(field), "->", hex(dest))
        for off in range(field, field + 4):
            bad = bytearray(body)
            bad[off] ^= 1
            reject(hex(off), "caller drift", lambda: check(bad))

    def corrupt(off):
        return image[:off] + bytes([image[off] ^ 1]) + image[off+1:]

    # Change the actual metadata in just the second ELF.
    resume = v.unwind_resume(image, secs)
    plt, = [s for s in secs if s["name"] == ".plt"]
    stub = plt["offset"] + resume - plt["address"]
    reject("PLT displacement", "unwind PLT", lambda: check(body, corrupt(stub + 2)))
    for section, name, reason in ((".dynstr", b"_Unwind_Resume", "unwind symbol"),
                                  (".strtab", b"_rjem_sdallocx", "GOT specialization"),
                                  (".strtab", b"_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup",
                                   "GOT specialization")):
        sec, = [s for s in secs if s["name"] == section]
        pos = sec["offset"] + v.table(image, secs, section).index(name + bytes(1))
        reject(name.decode(), reason, lambda: check(body, corrupt(pos)))

    slot = va + 0x29a + struct.unpack_from("<i", body, 0x296)[0]
    dyn, = [s for s in secs if s["name"] == ".rela.dyn"]
    entries = struct.iter_unpack("<QQq", v.table(image, secs, ".rela.dyn"))
    i, = [i for i, (addr, _, _) in enumerate(entries) if addr == slot]
    reject("RELATIVE addend", "GOT binding", lambda: check(body, corrupt(dyn["offset"] + 24 * i + 16)))


if __name__ == "__main__":
    main(sys.argv[1])
