"""Static ELF comparison and independent ordinal timestamp tests."""
import sys
from pathlib import Path
from hashlib import sha256

packet = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(packet.parent / "epoch-fallback"))
from replay import body, image, references, replay


def checked(data, digest):
    assert sha256(data).hexdigest() == digest
    damaged = bytearray(data)
    damaged[len(data)//2] ^= 1
    assert sha256(damaged).hexdigest() != digest
    print(len(data), digest, "middle bit flip rejected")


def date():
    resolver = body(0x1627430, 0x1627af5)
    checked(image[0x1626430:0x1626af5], "b0d96d106489da3b8e1ac32bde6d1c218cd99589c94ac30194a3e4811a2bb5c5")
    verify = body(0x1627b00, 0x1627bdb)
    checked(image[0x1626b00:0x1626bdb], "8d85dfb8ace615b3f9d93ffbbe5145e59dfd02c1282bcd7bb191babd2acff4d1")
    assert dict(references(resolver))[0x162786a] == 0x46be3b
    assert dict(references(verify))[0x1627b33] == 0x46b995
    assert any(i.address == 0x16279c9 and i.operands[0].imm == 0x1627b00 for i in resolver)
    checked(image[0x46be3b:0x46be3b+400], "d4998d79b18634a4227880dc249c5744dc4e028a3829363494a6a3a2e1cc82f4")
    checked(image[0x46b995:0x46b995+733], "a68431dafc3ea79ecc7641b371fdef73cca6769fbe20a95d9d15f1cca9c980a2")


if __name__ == "__main__":
    date()
    replay(packet, ("parsed_stamp", "ordinal_stamp"))
