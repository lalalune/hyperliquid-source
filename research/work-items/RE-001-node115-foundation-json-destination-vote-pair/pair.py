"""Compare the two drop paths. Inputs are data only."""
import hashlib
from pathlib import Path
import struct
import sys

sys.path.insert(0, "tools")
from elf_index import sections

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TREE, RESULT, SEED = 0x3930730, 0x3f375c0, 0x3f6cff0
FREE, RING, IO, ITER, RESUME = 0x64df4a0, 0x458cd30, 0x3f38b20, 0x393cba0, 0x63f0a50
PACKET = Path(__file__).resolve().parent
# Archive, byte offset, length, source hash, control hash.
BODIES = {
    TREE: ("RE-002-node115-collections-monomorph-census", 26432, 96,
           "3b5bd03dd717db15bfe115fc48f8b488dda50ab60e3613ff3fe5c53f88687c5e",
           "8d4592c0847ebf144d6e6b2fa2360d690b6be421f88a3184bac42e9db2dedb7c"),
    RESULT: ("RE-001-node115-rust-core-p06-p05-drops", 1859, 294,
             "099a09a4f03cfe66b74b7b184e868c6d22c0d9cba0eee04c872954fa9ab012ca",
             "9f84ad363e8ac676343767cd7f4c34c6643f1c99d77747061d766f8c909572ca"),
}
FIELDS = {TREE: {87: ITER}, RESULT: {
    61: FREE, 149: RING, 177: IO, 202: FREE, 231: ITER, 282: FREE, 290: RESUME}}
LSDA = bytes.fromhex("ffff01118d010c820200b00105f50100b501710000")


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def compare_object(obj, positive):
    sec = sections(obj)

    def get(name):
        s, = [s for s in sec if s["name"] == name]
        return obj[s["offset"]:s["offset"] + s["size"]]

    symbols, names = get(".symtab"), get(".strtab")
    iters = []
    for start, marker in ((TREE, "btree..map..BTreeMap"), (RESULT, "result..Result")):
        name, = [s["name"] for s in sec if s["name"].startswith(".text.")
                 and marker in s["name"] and "drop_in_place" in s["name"]]
        raw = get(name)
        check(sha(raw) == BODIES[start][3 if positive else 4], "object body")
        if not positive:
            check(sha(raw) in (PACKET / "offline.log").read_text(), "original miss")
            continue
        found = {}
        for pos, info, add in struct.iter_unpack("<QQq", get(".rela" + name)):
            target = FIELDS[start][pos]
            check(add == -4 and (info & 0xffffffff) == (9 if target == FREE else 4), "RELA")
            off, _, _, idx, value, _ = struct.unpack_from("<IBBHQQ", symbols, (info >> 32) * 24)
            label = names[off:].split(b"\0", 1)[0].decode()
            check(value == 0 and pos not in found, "relocation target")
            if target in (FREE, RESUME):
                check(not idx and label == ("sdallocx" if target == FREE else "_Unwind_Resume"), "extern")
            else:
                expected = {ITER: "btree..map..IntoIter", RING: "pair..Ring", IO: "pair7release"}
                check(expected[target] in sec[idx]["name"], "local definition")
                if target == ITER:
                    iters.append(idx)
            found[pos] = target
        check(found == FIELDS[start], "complete fields")
        if start == RESULT:
            check(get(".gcc_except_table" + name[5:]) == LSDA + bytes(3), "object LSDA")
    if positive:
        check(len(iters) == 2 and len(set(iters)) == 1, "shared iterator")


def landing(table, offset):
    # The call-site fields in these tables are all ULEB128.
    cursor = 2 if table[1] == 0xff else 3
    check(table[cursor] == 1, "encoding")
    cursor += 1

    def number():
        nonlocal cursor
        value = shift = 0
        while True:
            byte = table[cursor]
            cursor += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
            shift += 7

    size = number()
    end = cursor + size
    matches = []
    while cursor < end:
        start, length, pad, action = (number() for _ in range(4))
        if start <= offset < start + length:
            matches.append((pad, action))
    check(cursor == end and len(matches) == 1, "call site")
    return matches[0]


def main(paths):
    if paths:
        a, b, no_iter, default = (Path(p).read_bytes() for p in paths)
        check(a == b, "clean build")
        compare_object(a, True)
        compare_object(no_iter, False)
        compare_object(default, False)
    blob = Path("artifacts/node/115/hl-node").read_bytes()
    check(sha(blob) == NODE, "node")
    sec = {s["name"]: s for s in sections(blob)}

    def read(name, addr, size):
        s = sec[name]
        delta = addr - s["address"]
        check(0 <= delta <= s["size"] - size, "section")
        pos = s["offset"] + delta
        return blob[pos:pos + size]

    print(NODE)
    for start, fde, size in ((TREE, 0xe39418, 96), (RESULT, 0x127b0c8, 294), (SEED, 0x1280240, 1200)):
        disp, length = struct.unpack("<iI", read(".eh_frame", fde + 8, 8))
        check(fde + 8 + disp == start and length == size, "frame")
        if start != TREE:
            count, rel = struct.unpack("<Bi", read(".eh_frame", fde + 16, 5))
            expected = 0x314668 if start == RESULT else 0x317b00
            check(count == 4 and fde + 17 + rel == expected, "LSDA address")
    for start, (packet, offset, size, digest, _) in BODIES.items():
        raw = (PACKET.parent / packet / "bodies.bin").read_bytes()[offset:offset + size]
        check(sha(raw) == digest, "archive")
        target = read(".text", start, size)
        linked = bytearray(raw)
        for pos, dest in FIELDS[start].items():
            check(raw[pos:pos + 4] == bytes(4), "source field")
            struct.pack_into("<i", linked, pos, dest - (start + pos + 4))
            print(hex(start + pos), target[pos:pos + 4].hex(), hex(dest))
        check(linked == target, "placement")
        print(hex(start), digest, sum(x == y for x, y in zip(raw, target)), size)
        for pos in FIELDS[start]:
            bad = linked.copy()
            bad[pos] ^= 1
            check(bad != target, "control")
            print("rejected", hex(start + pos))
    tables = {SEED: read(".gcc_except_table", 0x317b00, 64),
              RESULT: read(".gcc_except_table", 0x314668, len(LSDA))}
    check(tables[RESULT] == LSDA, "target LSDA")
    print("LSDA", LSDA.hex())
    for owner, pc, dest, pad, action in (
        (SEED, 0x3f6d371, TREE, 0, 0),
        (SEED, 0x3f6d37d, RING, 0x3f6d44b, 0),
        (SEED, 0x3f6d3a2, IO, 0x3f6d430, 0),
        (SEED, 0x3f6d47b, RESULT, 0x3f6d49a, 1),
        (SEED, 0x3f6d48d, RESULT, 0x3f6d49a, 1),
        (RESULT, 0x3f37654, RING, 0x3f376c2, 0),
        (RESULT, 0x3f37670, IO, 0x3f376b5, 0),
        (RESULT, 0x3f376a6, ITER, 0, 0),
    ):
        call = read(".text", pc, 5)
        check(call == b"\xe8" + struct.pack("<i", dest - pc - 5), "call")
        check(landing(tables[owner], pc + 4 - owner) == (pad - owner if pad else 0, action), "pad")
        print(hex(pc), call.hex(), hex(dest), "pad", hex(pad), "action", action)


if __name__ == "__main__":
    main(sys.argv[1:])
