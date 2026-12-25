"""RE-009 #3910. Independently bounded compiler tables, labels and fields."""
import struct

from bindings import DECODE, DYNAMIC, LOOKUP, POLL, dispatch_base, edge, read, require, sha


def plan(inputs):
    """Derive every address from disjoint code and dynamic relocations."""
    result = []
    for a, n in [(DECODE, 7), (POLL, 8)]:
        addr = dispatch_base(a)
        cells = inputs[a][2]["dispatch"]
        require(len(cells) == n, "table extent")
        table = bytearray(4*n)
        for i, addend in enumerate(cells):
            struct.pack_into("<i", table, 4*i, a+addend-addr-4*i)
        result.append((a, ".rodata", addr, bytes(table), "dispatch"))
    pair = edge(0x2a0acc0, 0x213)
    kind, name = DYNAMIC[pair]
    task = inputs[POLL][2]["task"]
    ref, text = bytes.fromhex(task["pair"]), bytes.fromhex(task["name"])
    require(kind == "relative" and ref == struct.pack("<QQ", 0, len(text))
            and text == b"evm_archive_block", "task name object")
    result.extend([
        (POLL, ".data.rel.ro", pair, ref, "task reference"),
        (POLL, ".rodata", name, text, "task name"),
        (LOOKUP, ".rodata", edge(0x5b57620, 0x5d),
         bytes.fromhex(inputs[LOOKUP][2]["index"]), "index field"),
    ])
    return result


def compare(plans, predictions):
    entries, blob = [], bytearray()
    for owner, section, addr, buf, role in plans:
        target = read(addr, len(buf))
        require(buf == target and buf != read(addr+1, len(buf)), "constant placement")
        for i in range(len(buf)):
            changed = bytearray(buf)
            changed[i] ^= 1
            require(changed != target, "accepted changed constant")
        if role == "dispatch":
            refs = [r for r in predictions[owner][1] if r["base"] == addr]
            starts = [r["addend"]+4 for r in refs]
            require(starts == ([0] if owner == DECODE else [0, 16]), "dispatch references")
            for off in range(0, len(buf), 4):
                disp = struct.unpack_from("<i", buf, off)[0]
                changed = bytearray(buf)
                struct.pack_into("<i", changed, off, disp+1)
                require(changed != target, "redirected table slot")
            if owner == POLL:  # Already placed and registered in RE-011 #3922.
                continue
        source = bytes(len(buf)) if role == "dispatch" else buf
        entry = dict(owner=owner, section=section, address=addr, size=len(buf), role=role,
                     source_offset=len(blob), raw_sha256=sha(source), placed_sha256=sha(buf),
                     raw_equal=sum(x == y for x, y in zip(source, target)))
        if role == "task reference":
            entry["relative_addend"] = DYNAMIC[addr][1]
        entries.append(entry)
        blob.extend(buf)
        print(role, hex(addr), len(buf), "bytes")
    print("additional constants", len(entries), "bytes", len(blob),
          "before placement", sum(e["raw_equal"] for e in entries))
    return entries, blob
