"""Predict the two direct outcome serializer bodies from outside code and data."""
from collections import defaultdict
from pathlib import Path
import struct
import sys
import capstone

sys.path.insert(0, "research/work-items/RE-007-risk-settled-rmp")
from check import elf, objects, require
from deployer import deployer
from replay import predict, role


def keys(t):
    result = {}
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, expected in [(0x3c033f0, b'ofd'), (0x3c050b0, b'sndDf'), (0x3c04aa0, b'')]:
        seen = bytearray()
        for ins in dis.disasm(t.read(start, t.fde_extent(start)), start):
            if ins.mnemonic != "lea" or "rip" not in ins.op_str:
                continue
            addr = ins.address + ins.size + struct.unpack_from("<i", ins.bytes, ins.size-4)[0]
            if not 0x7b0000 <= addr < 0x7f0000:
                continue
            if expected:
                key = elf.rodata(t, addr, 1)
                if key not in expected:
                    continue
                seen.extend(key)
            else:
                hits = [k for k in (b'SideMap', b'OutcomeDeployer') if elf.rodata(t, addr, len(k)) == k]
                if not hits:
                    continue
                key, = hits
            require(result.setdefault(key, addr) == addr, "conflicting keys")
            print(hex(ins.address), key, hex(addr))
        require(seen == expected, "field order")
    require(len(result) == 8, "literal count")
    return result


def main():
    t = elf.Target()
    print("node #115", elf.TARGET_SHA256)
    pool = keys(t)
    allocator = predict(t)
    funcs, _, data = objects(Path(sys.argv[1]))
    candidates = defaultdict(list)
    measured = (0x3c04e50, 0x3c03250)
    for addr in sorted(t._fdes[0]):
        if 0x3bf6950 <= addr < 0x6400000 and addr not in measured:
            candidates[t.fde_extent(addr)].append(addr)
    bindings = {}
    for start, record in zip(measured, ("OutcomeSpec", "OutcomeEntry")):
        name, = [s for s, (body, _) in funcs.items()
                 if record+"$GT$9serialize" in s and len(body) == t.fde_extent(start)]
        body, fields = funcs[name]
        placed = bytearray(body)
        for f in fields:
            key = f["symbol"].removeprefix(".text.")
            pos = f["offset"]
            if f['kind'] == 2:
                addr = pool[data[key]]
            elif key in bindings:
                addr = bindings[key]
            else:
                require(f["kind"] == 4, "call")
                helper, rel = funcs[key]
                n = len(helper)
                if n == 219:
                    require('serialize_newtype_struct' in key, "deployer")
                    string_writer = rel[1]['symbol'].removeprefix(".text.")
                    hits = [deployer(t, helper, rel, bindings[string_writer], candidates)]
                else:
                    hits = []
                    for candidate in candidates[n]:
                        dst = t.read(candidate, len(helper))
                        if elf.bp.compare(helper, dst, elf.strip(rel))['relocation_qualified']:
                            if n == 368:
                                nested = [r for r in rel if 'TaggedName' in r['symbol']]
                                require(len(nested) == 2, "two name fields")
                                x, y = [int(f['resolved'], 16) for f in elf.resolve([dict(r) for r in nested], dst, candidate)]
                                name_body, refs = funcs[nested[0]['symbol'].removeprefix('.text.')]
                                if x != y or t.fde_extent(x) != len(name_body):
                                    continue
                                if not elf.bp.compare(name_body, t.read(x, len(name_body)), elf.strip(refs))['relocation_qualified']:
                                    continue
                                print("TaggedName", hex(candidate), hex(x), len(name_body))
                            if n == 232:
                                placed_helper = bytearray(helper)
                                require(len(rel) == 2, "None calls")
                                for r in rel:
                                    off = r["offset"]
                                    require(r["kind"] == 4 and r["addend"] == -4, "None RELA")
                                    target = allocator[role(r["symbol"])]
                                    struct.pack_into("<i", placed_helper, off, target-candidate-off-4)
                                print("None", hex(candidate), "placed", placed_helper == dst)
                                if placed_helper != dst:
                                    continue
                            hits.append(candidate)
                print(hex(start), pos, "caller build helper length", n, [hex(a) for a in hits])
                addr, = hits
                bindings[key] = addr
            require(f['addend'] == -4 and f['width'] == 4, "RELA")
            struct.pack_into("<i", placed, pos, addr - 4 - start - pos)
            print("placement", pos, hex(addr))
        target = t.read(start, len(body))
        require(placed == target, "placed bytes")
        for f in fields:
            damaged = bytearray(placed)
            damaged[f["offset"]] ^= 1
            require(damaged != target, "wrong placement")
        bindings[name] = start
        print(record, hex(start), len(body), elf.sha(placed), "field controls", len(fields))


if __name__ == "__main__":
    main()
