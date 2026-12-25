#!/usr/bin/env python3
"""RE-011 #3922. Interpret the #115 populated-block serializer on supplied header blooms."""

import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-011-i3922-receipt-logs"))
import receipt  # noqa: E402

x = receipt.x
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BLOCK, HEADER, ENTRY, HEX = 0x299E250, 0x22DB990, 0x262D8A0, 0x298C310
PREFIX = ["hash", "parentHash", "logsBloom", "number", "gasLimit", "gasUsed",
          "timestamp", "baseFeePerGas", "blobGasUsed", "excessBlobGas", "transactions"]


def block_reply(image, bloom, view, patches=None):
    run = receipt.Receipt(image, patches)
    m = run.m
    mem = m.memory
    mem.reset(x.HEAP_SIZE)
    run.bump = receipt.BUMP
    header = bytearray(0x3C0)
    struct.pack_into("<QQQQQQ", header, 0, 1, 100_000_000, 1, 0, 1, 42)
    header[0xFF] = 0x41
    header[0x100:0x200] = bloom
    header[0x200] = 0x5A
    struct.pack_into("<QQQQ", header, 0x220, 7, 3_000_000, 21_000, 1_700_000_001)
    header[0x350:0x370] = bytes([0xB1]) * 32
    header[0x370] = view  # 0 objects or 1 hashes, both empty
    mem.put_bytes(receipt.OUT, bytes(header))
    mem.put_bytes(receipt.WRITER, struct.pack("<QQQQ", receipt.BUF_CAP, receipt.BUF, 0, 1 << 32))
    mem.write(receipt.SER, 8, receipt.WRITER)
    assert m.run(BLOCK, {x.RDI: receipt.OUT, x.RSI: receipt.SER}) == 0
    assert {BLOCK, HEADER, ENTRY, HEX, 0x298C360, 0x25BF160, 0x22F2F70} <= m.seen
    return mem.bytes_at(receipt.BUF, mem.read(receipt.WRITER + 0x10, 8)).decode()


def receipt_bloom(image, logs):
    case = receipt.case("accrual", [{"logs": logs, "cumulative": 21_000}])
    run = receipt.Receipt(image)
    result = run.build(case, 0)
    assert result["outcome"] == "ok"
    if logs:
        assert 0x144F630 in run.m.seen
    return bytes.fromhex(json.loads(result["json"])["logsBloom"][2:])


def main():
    image = x.load_image(expected=SHA)
    print("node #115 SHA-256", SHA)
    for start, end in ((BLOCK, 0x299E40B), (HEADER, 0x22DBD58), (ENTRY, 0x262D954),
                       (HEX, 0x298C3FD), (0x25BF160, 0x25BF287), (0x144F630, 0x144F95C)):
        assert image.exact_fde(start) == (start, end)
        print(f"FDE {start:#x}..{end:#x}")

    def read(va, size):
        return image.blob[image.offset(va):image.offset(va) + size]

    for site, op, target in ((0x260AD6D, "call", BLOCK), (0x299E2BA, "call", HEADER),
                             (0x22DBA85, "call", ENTRY), (0x262D924, "jmp", HEX),
                             (0x298C3D9, "call", 0x25BF160)):
        inst = x.decode(read, site)
        assert inst.op == op and inst.target == target
        print(f"{op} {site:#x} -> {target:#x}")
    assert read(0x5EAA82, 9) == b"logsBloom"
    assert read(0x22DBA6F, 7) == bytes.fromhex("48 8d 8b 00 01 00 00")
    assert read(0x22DBA7D, 5) == bytes.fromhex("ba 09 00 00 00")
    assert read(0x298C3D1, 5) == bytes.fromhex("b9 02 02 00 00")

    log1 = {"address": "22" * 20, "topics": ["e0" * 32], "data": "dead"}
    log2 = {"address": "33" * 20, "topics": ["55" * 32, "f0" * 32], "data": "beef"}
    cases = [("empty", receipt_bloom(image, [])),
             ("first", receipt_bloom(image, [log1])),
             ("both", receipt_bloom(image, [log1, log2])),
             ("ascending", bytes(range(256)))]
    changes = {"offset": {0x22DBA72: 1}, "key-width": {0x22DBA7E: 8}, "hex-width": {0x298C3D2: 1}}
    for name, bloom in cases:
        assert len(bloom) == 256
        if name != "ascending":
            print(name, "bits", [b for b in range(2048) if int.from_bytes(bloom, "big") >> b & 1])
        for view in (0, 1):
            reply = block_reply(image, bloom, view)
            obj = json.loads(reply)
            assert [key for key in obj if key in PREFIX] == PREFIX
            assert obj["logsBloom"] == "0x" + bloom.hex()
            assert obj["transactions"] == []
            print(name, "variant", view, reply)
            for patch in changes.values():
                mutated = json.loads(block_reply(image, bloom, view, patch))
                assert mutated.get("logsBloom") != obj["logsBloom"]
    print("8 block objects verified, all 24 offset and length controls detected")


if __name__ == "__main__":
    main()
