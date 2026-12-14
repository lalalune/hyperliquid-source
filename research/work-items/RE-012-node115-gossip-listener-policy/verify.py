"""RE-012. Check selected #115 CLI, listener, transport and IP claim instructions."""
import argparse
import json
import struct
import sys
from itertools import product
from pathlib import Path

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
from bole_rate115 import SHA256, load_image
from byte_progress import digest, require

# Site ranges are inclusive at the last instruction start.
SITES = """
564ccf7-564cd06 564cd14-564cd34 564cd36-564cd70 564cd97-564cd9f 564ceb5
2ae4367-2ae437a 2ae4422-2ae442a 2ae4477-2ae447f 2ae44c8-2ae44ce
2ae45cc 2ae4604-2ae4627 2ae542f 2ae5469-2ae548c
2b7b64c 2b7b732-2b7b73f 2b7b74d-2b7b75d 2cde52b-2cde533 2cde54d-2cde56b
2cde692 2cde6d0-2cde6f4 2cdf527 2cdf567-2cdf58b
2aeaf5e-2aeaf62 2aeaf8e-2aeaf90 2aee9eb-2aeea03
2aebb0e 2aebb3f 2aebb96 2aebbaa 2aebbc0-2aebbc5 2aebc18 2aebc35
2aebda2-2aebda9 2aece01 2aece19-2aece22 2aecf3b-2aecf5d
2aed0b3 2aed0c4-2aed0cb 2aed0e3-2aed0ec 2aed13e 2aed205-2aed23e
2cb656e-2cb6572 2cb659e-2cb65a0 2cb9f2a-2cb9f42
2cb712e 2cb715f 2cb71b6 2cb71ca 2cb71e0-2cb71e5 2cb7238 2cb7255
2cb73c2-2cb73c9 2cb8421 2cb855b-2cb857d 2cb86d3 2cb86e4-2cb86eb
2cb8703-2cb870c 2cb875e 2cb8825-2cb885e
2ad52d1 2ad5317-2ad531a 2ad5386-2ad5396 2ad53d9 2ad5405 2ad5483-2ad5493 2ad54ad
2ad5640 2ad5697-2ad569a 2ad570b-2ad571b 2ad575b 2ad5783 2ad57fe-2ad580e 2ad5828
2accf87 2acd054-2acd05b 2acd375-2acd383 2acd87a-2acd888 2acd953-2acd96f
2ad0e54-2ad0e5b 2ad0f21-2ad0f28 2ad0f6d-2ad0f83 2ad0fc3-2ad0fd8
2ad1033-2ad1048 2ad1109-2ad1125 2ad11a0-2ad11ca 2ad13d3-2ad13f5
2ad16b4-2ad16c4 2ad1774-2ad17ab 2ad17db-2ad17ec 2ad185b-2ad188e
2ad18bf-2ad18c3 2ad1abb-2ad1ac4 2ad1e27 2ad1f84 2ad2069
2ace08b-2ace0cd 2ace3ec 2ad20a7-2ad20e9 2ad240d 2ad241c
5a628e3-5a628f3 5a62990 5a629d5-5a629da 5a62a22-5a62a33 5a62a76-5a62a7b
5a62ab9-5a62ac8 4fac71a-4fac71f 4fac735-4fac76d 4da6cd2-4da6cd6 4da6cf8-4da6d12
2acffc8 2ad3ff0 2ac0f70 4fb530f-4fb5314 4fb536e-4fb539e
"""
LISTENER = """
2ad5a3c-2ad5a58 2ad5a84 2ad5b79-2ad5b87 2ad5c44 2ad5c60-2ad5c89
2ad5e80-2ad5e8c 2ad5ea2 2ad5eb3 2ad5ee4-2ad5eee 2ad5fae
2ad5fcd-2ad5ff9 2ad610f-2ad612b 2ad617e-2ad6196 2ad62f2-2ad6307
2ad631a-2ad633a
"""
# Constructor, dispatch table, task poll callback, connection handler.
TASKS = [
    (0x2cd1070, 0x6449600, 0x2b1d9a0, 0x2accee0),
    (0x2cd1970, 0x6449790, 0x2b26920, 0x2accee0),
    (0x2cd0e80, 0x6449a60, 0x2b22010, 0x2ad0db0),
    (0x2cd2670, 0x64498d0, 0x2b24840, 0x2ad0db0),
]
SLOTS = {
    0x64e73c8: 0x564cce0, 0x64df6b8: 0x1680e80,
    0x64478b8 + 24: 0x2ad6560, 0x64478d8 + 24: 0x2ad5980,
    0x64e7318: 0x5a628d0, 0x64e7348: 0x4fb98f0,
    0x64e7338: 0x4fac710, 0x64e7290: 0x4fb52e0,
}
EDGES = {
    0x564ccf7: 0x92a7be, 0x564cd5a: 0x564cd9c,
    0x2ae437a: 0x64e73c8, 0x2b7b73f: 0x64e73c8,
    0x2ae4627: 0x2aeaef0, 0x2ae548c: 0x2aeaef0,
    0x2cde6f4: 0x2cb6500, 0x2cdf58b: 0x2cb6500,
    0x2aeaf90: 0x2aee9eb, 0x2cb65a0: 0x2cb9f2a,
    0x2aee9eb: 0x605e45, 0x2cb9f2a: 0x60f22a,
    0x2aeea03: 0x64df6b8, 0x2cb9f42: 0x64df6b8,
    0x2aecf5d: 0x2ad5600, 0x2cb857d: 0x2ad5600,
    0x2aed23e: 0x2ad5280, 0x2cb885e: 0x2ad5280,
    0x2ad54ad: 0x64478b8, 0x2ad5828: 0x64478d8,
    0x2ad5a4b: 0x2ad5b87, 0x2ad662b: 0x2ad6767,
    0x2ad6325: 0x2b3f300, 0x2ad633a: 0x2b403a0,
    0x2ad6f05: 0x2b3f120, 0x2ad6f1a: 0x2b3fc30,
    0x2b3f328: 0x2cd1070, 0x2b403cf: 0x2cd1970,
    0x2b3f148: 0x2cd0e80, 0x2b3fc5f: 0x2cd2670,
    0x2acd888: 0x2acd975, 0x2ad1782: 0x2ad188e, 0x2ad17a3: 0x64e7348,
    0x2ad17db: 0x2ae0920, 0x2ad1880: 0x64e7318, 0x2acd967: 0x64e7318,
    0x5a628ed: 0x5a62985, 0x5a629d5: 0x4f207d0, 0x5a62a22: 0x4f2b1b0,
    0x5a62a29: 0x5a628f3, 0x5a62a33: 0x5a628f3, 0x5a62a76: 0x4f1fe90,
    0x5a62ab9: 0x4f27090, 0x5a62ac0: 0x5a628f3,
    0x2ace0be: 0x64e7338, 0x2ad20da: 0x64e7338,
    0x2ace0cd: 0x2ace3c6, 0x2ad20e9: 0x2ad23e7,
    0x2ace3ec: 0x60567b, 0x2ad240d: 0x60567b,
    0x4fac756: 0x4fac76d, 0x4fac740: 0x4dccf20, 0x4fac74a: 0x4da6c80,
    0x2acffc8: 0x2ac0f60, 0x2ad3ff0: 0x2ac0f60, 0x2ac0f70: 0x64e7290,
    0x4fb530f: 0x4dccf20, 0x4fb5383: 0x4fb53a3, 0x4fb539e: 0x4da86a0,
}
LITERALS = {
    0x92a7be: b"chain", 0x605e45: b"unsupported chain", 0x60f22a: b"unsupported chain",
    0x60567b: b"closing gossip stream because peer is already connected",
    0x93ac00: b"maybe_reject_peer_reason_is_firewall_validator",
    0x93ac2e: b"maybe_reject_peer_reason_is_sentry",
}
# Deliberately independent of the target SHA and the FDE digests.
CHECKS = {
    0x564cd49: "b954657374", 0x564cd50: "ba746e6574", 0x564cd9c: "40b502",
    0x2aecf5a: "4531c0", 0x2cb857a: "4531c0",
    0x2ad5b87: "c644240804", 0x2ad6767: "c644240804",
    0x2ad5e87: "80fa04", 0x2ad6a67: "80fa04",
    0x5a628ea: "803900", 0x5a62a2f: "807b1802", 0x5a62ac6: "b001",
    0x4fac752: "4883f902", 0x4fac756: "7315", 0x4fac758: "48ffc1",
    0x4fb5371: "4883fe01", 0x4fb5378: "4883d7ff",
}


def local_check(raw, pc):
    require(raw.hex() == CHECKS[pc], f"bad policy operand {pc:#x}")


def verify():
    im = load_image()
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    fdes, decoded, sites = {}, {}, set()
    slots, edges = SLOTS.copy(), EDGES.copy()

    def read(pc, n):
        off = im.offset(pc)
        return im.blob[off:off+n]

    def instructions(pc):
        start, end = im.fde(pc)
        if start not in decoded:
            require(im.exact_fde(start) == (start, end), "FDE bounds")
            code = read(start, end-start)
            ins = {x.address: x for x in decoder.disasm(code, start)}
            require(sum(x.size for x in ins.values()) == len(code), f"short decode {start:#x}")
            decoded[start] = ins
            fdes[hex(start)] = [hex(end), im.offset(start), digest(code)]
        return decoded[start]

    def add(spec, delta=0):
        for pair in spec.split():
            limits = [int(x, 16) + delta for x in pair.split("-")]
            code = instructions(limits[0])
            require(all(pc in code for pc in limits), f"instruction boundary {limits[0]:#x}..{limits[-1]:#x}")
            sites.update(pc for pc in code if limits[0] <= pc <= limits[-1])

    add(SITES)
    for delta in (0, 0xbe0):
        add(LISTENER, delta)
    for start, slot, poll, handler in TASKS:
        add("2cd0f1f-2cd0f33 2cd0f4e-2cd0f55 2cd0f84-2cd0f99 2cd0fd8-2cd0fe8", start-0x2cd0e80)
        add("2b22078 2b221eb-2b221f9", poll-0x2b22010)
        slots[slot] = poll
        edges[start+0xce] = slot
        edges[poll+0x1e9] = handler
    sites.update(edges)
    proof = {}
    for pc in sorted(sites):
        ins = instructions(pc)[pc]
        proof[hex(pc)] = [ins.bytes.hex(), ins.mnemonic + " " + ins.op_str]
        if pc in edges:
            dest = (pc + ins.size + ins.disp if "rip" in ins.op_str else ins.operands[-1].imm)
            require(dest == edges[pc], f"edge {pc:#x} to {dest:#x}")
    relative = im.relative()
    for pc, dst in slots.items():
        require(relative[pc] == dst, f"relative relocation {pc:#x}")
    for pc, literal in LITERALS.items():
        require(read(pc, len(literal)) == literal, f"literal {pc:#x}")
    rejected = 0
    for pc in CHECKS:
        require(pc in sites, f"missing check {pc:#x}")
        raw = instructions(pc)[pc].bytes
        local_check(raw, pc)
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            try:
                local_check(bad, pc)
            except ValueError:
                rejected += 1
            else:
                raise ValueError(f"undetected corruption {pc+i:#x}")

    # Extract both decision constants from the selected immediate operands.
    special = instructions(0x5a62a2f)[0x5a62a2f].operands[1].imm
    limit = instructions(0x4fac752)[0x4fac752].operands[1].imm
    roles = [[chain, validator, sentry, validator or index == special or sentry]
             for (index, chain), validator, sentry in product(
                 enumerate(["Local", "Sandbox", "Testnet", "Mainnet"]), [False, True], [False, True])]
    counts = [[n, n < limit, min(n + 1, limit), max(0, n-1)] for n in range(limit+1)]
    return dict(target=SHA256, capstone=cs.__version__, fdes=fdes, sites=proof,
                edges={hex(k): hex(v) for k, v in edges.items()},
                relative={hex(k): hex(v) for k, v in slots.items()},
                restricted_policy=roles, claim_counts=counts, byte_controls=rejected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    records = verify()
    path = HERE / "records.json"
    content = json.dumps(records, indent=2, sort_keys=True) + "\n"
    if parser.parse_args().write:
        path.write_text(content)
    require(path.read_text() == content, "stale policy records")
    print(SHA256, {k: len(records[k]) for k in ("fdes", "sites", "edges", "relative", "restricted_policy")})
    print(records["byte_controls"], "rejected local corruption controls")
