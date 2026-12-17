"""RE-010 #3914. Static comparison of three NonceSetDe array read paths."""
import csv
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

if not __debug__:
    sys.exit("Refusing Python -O: checks require assertions")

NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Linked wrapper VA, size, called reader VA. See work/index/node-115-fde.tsv.
ROWS = [(0x2923C30, 353, 0x17CA720), (0x4227D30, 337, 0x2F44BA0),
        (0x5B07C50, 353, 0x47C1BA0)]
# Half-open offsets from reader entry. Include both raw and cached dispatch.
SPANS = [(0, 0x7A), (0xC9, 0xD4), (0xF8, 0x105), (0x126, 0x146),
         (0x21B, 0x370), (0x438, 0x463), (0x4C0, 0x4ED)]
SLOTS = {0x25F: 0x64DF480, 0x32E: 0x64E2580, 0x35E: 0x64E2620}


def relative(data, pos, base):
    return base + pos + 4 + struct.unpack_from("<i", data, pos)[0]


def selected(body):
    return b"".join(body[a:b] for a, b in SPANS)


def check(body, va, image, reference):
    # Rebind the four RIP displacements only after checking their referents.
    table = relative(body, 0x139, va)
    assert 0x430400 <= table <= 0x430400 + 0x76E640 - 4 * 0xDE
    for marker, dst in [(0x90, 0x21B), (0xDC, 0x4C0), (0xDD, 0x438)]:
        assert table + struct.unpack_from("<i", image, table + marker * 4)[0] == va + dst
    for offset, slot in SLOTS.items():
        assert relative(body, offset, va) == slot
    normalized = bytearray(body)
    for offset in (0x139, *SLOTS):
        normalized[offset:offset + 4] = reference[offset:offset + 4]
    assert selected(normalized) == selected(reference)
    return table


def main():
    image = NODE.read_bytes()
    assert hashlib.sha256(image).hexdigest() == SHA
    print("RE-010 #3914 Linux x86-64 node #115", SHA, sys.version.split()[0])
    print(subprocess.check_output(["objdump", "--version"], text=True).splitlines()[0])
    with open("work/index/node-115-fde.tsv") as f:
        ranges = {(int(r["start_va"], 16), int(r["end_va"], 16))
                  for r in csv.DictReader(f, delimiter="\t") if r["section"] == ".text"}

    # .text VA - file offset = 0x1000. .rodata VA = file offset.
    first = ROWS[0][2]
    ref = image[first - 0x1000:first - 0x1000 + 3627]
    # Unsigned min(count, limit) in r12d. EBP remains the loop counter.
    assert ref[0x23A:0x23C] == b"\x81\xfd"
    limit = struct.unpack_from("<I", ref, 0x23C)[0]
    assert limit == 131072
    assert ref[0x240:0x24A] == bytes.fromhex("41bc00000200 440f42e5")
    assert ref[0x292:0x294] == bytes.fromhex("ffcd")
    print(f"initial reserve limit={limit} elements ({limit * 8} bytes)")
    for caller, size, va in ROWS:
        assert (caller, caller + size) in ranges and (va, va + 3627) in ranges
        prefix = image[caller - 0x1000:caller - 0x1000 + 34]
        assert prefix[12:15] == bytes.fromhex("488d15")
        name = relative(prefix, 15, caller)
        assert image[name:name + 10] == b"NonceSetDe"
        assert prefix[19:30] == bytes.fromhex("488d7c2408 b90a000000 e8")
        assert relative(prefix, 30, caller) == va
        body = image[va - 0x1000:va - 0x1000 + 3627]
        table = check(body, va, image, ref)
        raw = sum(x == y for x, y in zip(selected(body), selected(ref)))
        print(f"{caller:#x} name={name:#x} reader={va:#x} table={table:#x} "
              f"raw={raw}/{len(selected(ref))} rebound_diff=0 "
              f"selected_sha256={hashlib.sha256(selected(body)).hexdigest()}")

    for offset in (0x139, 0x23E, 0x246, 0x292, 0x35E, 0x454):
        corrupt = bytearray(ref)
        corrupt[offset] ^= 1
        try:
            check(corrupt, first, image, ref)
        except AssertionError:
            print(f"rejected reader bit flip +{offset:#x}")
        else:
            raise RuntimeError("accepted mutation")

    for a, b in SPANS:
        lines = subprocess.check_output(
            ["objdump", "-dw", "-Mintel", f"--start-address={first+a:#x}",
             f"--stop-address={first+b:#x}", NODE], text=True)
        for line in lines.splitlines():
            if "\t" in line:
                print(line.split(" <")[0].rstrip())


if __name__ == "__main__":
    main()
