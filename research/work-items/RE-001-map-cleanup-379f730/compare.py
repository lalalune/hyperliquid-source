"""Two #115 Rows visitors and their vector cleanup. Run from repository root."""
import hashlib
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "RE-002-node115-elf-json-small-map"))
import replay

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SEQ, BYTES, CLEAN = 0x379f730, 0x378e040, 0x36cee50


def digest(data):
    return hashlib.sha256(data).hexdigest()


def difference(body, target, mask):
    if len(body) != len(target):
        return None
    return [i for i, (x, y) in enumerate(zip(body, target)) if x != y and i not in mask]


def compare(path):
    objects = replay.Objects(path)
    records = set()
    for obj in objects.files:
        for sym in obj["symbols"]:
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            name = objects.names[sym.name]
            if name.startswith("<p06rows::l1::Rows<[u8; 32: usize], p06rows::Row>") and "::visit_seq::<" in name:
                assert ("ReadRefReader" in name) != ("Copied" in name)
                start = SEQ if "ReadRefReader" in name else BYTES
            elif name == "core::ptr::drop_in_place::<alloc::vec::Vec<([u8; 32: usize], p06rows::Row)>>":
                start = CLEAN
            else:
                continue
            section = sym["st_shndx"]
            body = objects.data(obj, section)
            assert sym["st_value"] == 0 and len(body) == sym["st_size"]
            fields = []
            for off, rel in sorted(obj["relocs"][section].items()):
                assert rel["r_info_type"] in (2, 4, 9) and rel["r_addend"] == -4
                assert 0 <= off <= len(body) - 4
                role = objects.role(obj, obj["symbols"][rel["r_info_sym"]])
                fields.append((off, rel["r_info_type"], role))
            records.add((start, body, tuple(fields)))
    assert {row[0] for row in records} == {SEQ, BYTES, CLEAN}
    return sorted(records)


def report(image, mode, records):
    for start, body, fields in records:
        end = image.fdes[start]
        target = image.read(start, end - start)
        mask = {i for off, _, _ in fields for i in range(off, off + 4)}
        assert len(mask) == 4 * len(fields)
        bad = difference(body, target, mask)
        print(mode, hex(start), hex(end), "target", len(target), digest(target),
              "object", len(body), digest(body))
        if bad is None:
            assert start == BYTES or (start == SEQ and mode == "single")
            print("extent mismatch, no aligned count")
            continue
        assert start != BYTES
        print("raw", sum(x == y for x, y in zip(body, target)), "/", len(body),
              "unmasked differences", bad, "of", len(body) - len(mask))
        print("object offset, ELF relocation type, role, target VA or slot")
        for off, kind, role in fields:
            dest = start + off + 4 + int.from_bytes(target[off:off+4], "little", signed=True)
            print(off, kind, role, hex(dest))
        if bad:
            assert mode == "shared" and len(bad) == 9
            i = bad[0]
            print("first difference", hex(start+i), "target", target[i:i+11].hex(),
                  "object", body[i:i+11].hex())
        else:
            assert mode == "single" and start == CLEAN
            assert difference(body[:-1], target, mask) is None
            assert difference(body + b"\0", target, mask) is None
            for i in set(range(len(body))) - mask:
                flip = bytearray(body)
                flip[i] ^= 1
                assert difference(flip, target, mask) == [i]
            print("short, long and all unmasked flips rejected")


if __name__ == "__main__":
    assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
    assert digest(Path("artifacts/node/115/hl-node").read_bytes()) == SHA
    print("Linux x86-64 node #115", SHA)
    image = replay.Image()
    for address, dest in [(0x322da33, SEQ), (0x322dd48, BYTES)]:
        call = image.read(address, 5)
        assert 0x322d850 <= address < image.fdes[0x322d850] - 4
        assert call[0] == 0xe8 and address + 5 + int.from_bytes(call[1:], "little", signed=True) == dest
        print(hex(address), call.hex(), "calls", hex(dest))
    # Check the first capacity and the nested store load in both destructors.
    for address, cap, store in [(0x36dc730, "488b37", "488b4330"),
                                (0x3d95770, "488b7720", "488b4350")]:
        code = image.read(address, image.fdes[address] - address)
        assert len(code) == 219 and code[10:].startswith(bytes.fromhex(cap))
        assert bytes.fromhex(store) in code
        print("cleanup", hex(address), len(code), digest(code), code[:56].hex())
    for mode in ("shared", "single"):
        first, second = [compare(Path(directory) / mode) for directory in sys.argv[1:]]
        assert first == second
        assert len(first) == 3
        report(image, mode, first)
