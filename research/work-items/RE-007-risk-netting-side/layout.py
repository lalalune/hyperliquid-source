"""RE-007 #3916. Pair the netting caller along both successors of each branch."""
from pathlib import Path
import struct
import tempfile

import dispatch as d
import release_paths as release
from dispatch import A, decode, elf, events, link, need, uw

CSE = "-Cllvm-args=-csuses-threshold=0"


def graph(body, raw, fields):
    src, dst = decode(body), decode(raw)
    need(len(src) == len(dst) == 181 and len(raw) == 783, "extent")
    rel = {r["offset"]: r for r in fields}
    pending = [(0, 0)]
    pairs, back, aliases = {}, {}, {}
    used, seen = set(), set()
    jumps = [set(), set()]
    diffs = []

    def skip(ins, pc, side):
        need(pc in ins, "boundary")
        j = ins[pc]
        if j.mnemonic == "jmp":
            need(j.bytes[0] in (0xeb, 0xe9), "direct jump")
            jumps[side].add(pc)
            pc = j.operands[0].imm
            need(pc in ins and ins[pc].mnemonic != "jmp", "jump target")
        return pc

    while pending:
        a, b = pending.pop()
        a, b = skip(src, a, 0), skip(dst, b, 1)
        if a in pairs:
            need(pairs[a] == b, "shared destination")
            continue
        need(b not in back, "duplicate")
        pairs[a], back[b] = b, a
        i, j = src[a], dst[b]
        u, v = a+i.size, b+j.size
        if b in d.SITES:
            dest, role = d.SITES[b]
            need(u-4 in rel and i.bytes[:-4] == j.bytes[:-4] and i.bytes[-4:] == bytes(4),
                 "field prefix")
            r = rel[u-4]
            d.field(r, b, i, dest, role)
            need(A+v+struct.unpack("<i", j.bytes[-4:])[0] == dest, "field destination")
            need(aliases.setdefault(dest, r["symbol"]) == r["symbol"], "repeated reference")
            used.add(u-4)
            seen.add(b)
            if dest in (0x64df830, 0x64df6a0):
                continue  # noreturn unwrap panic
        elif j.mnemonic.startswith("j"):
            flip = (i.mnemonic, j.mnemonic) == ("jo", "jno")
            need(i.mnemonic == j.mnemonic or flip, "condition")
            x, y = i.operands[0].imm, j.operands[0].imm
            if flip:
                x, u = u, x
            pending.append((x, y))
            if i.bytes != j.bytes:
                diffs.append((hex(a), i.bytes.hex(), hex(b), j.bytes.hex()))
        else:
            need(i.bytes == j.bytes, ("instruction", a, b))
            if j.mnemonic == "ret":
                continue
        pending.append((u, v))
    need(set(src)-pairs.keys() == jumps[0] and set(dst)-back.keys() == jumps[1], "unvisited")
    need(used == rel.keys() and len(fields) == 26 and seen == d.SITES.keys(), "fields")
    need(len(set(aliases.values())) == len(aliases)-1 and
         aliases[0x64fda80] == aliases[0x64fdaf8], "symbol sharing")
    return pairs, jumps, sorted(diffs)


def controls(code, raw, refs):
    def reject(*args):
        try:
            graph(*args)
        except ValueError:
            return
        raise ValueError("accepted corruption")

    for side, data in enumerate((code, raw)):
        args = [code, raw, refs]
        args[side] = data[:-1]
        reject(*args)
        for pc, ins in decode(data).items():
            if ins.mnemonic.startswith("j") or "rip" in ins.op_str or ins.mnemonic == "call":
                offset = pc+ins.size-1
                args[side] = data[:offset]+bytes([data[offset] ^ 1])+data[offset+1:]
                reject(*args)
        print("rejected truncation and edits to 24 jumps and 26 field instructions", side)
    for n, r in enumerate(refs):
        bad = refs.copy()
        bad[n] = dict(r, addend=r["addend"]+1)
        reject(code, raw, bad)
    print("rejected 26 shifted addends")


def check(t, node, args, root, flags, delta, length, call, helper):
    print("delta.rs", delta, "flags", *flags)
    code, refs, frame = d.build(root, args, flags, delta=delta)
    raw = t.read(A, t.fde_extent(A))
    native = node.frame(A)
    need(len(code) == length and native["range"] == len(raw), "caller range")
    print("caller", length, elf.sha(code), code.hex())
    print("CIE", frame["cie"].hex(), "CFA", frame["cfa"].hex())
    pairs, jumps, diffs = graph(code, raw, refs)
    need(len(pairs) == 173 and pairs[call] == 0x289, "paired instructions")
    print("changed conditional branches", diffs)
    src, dst = decode(code), decode(raw)
    for ins, pcs in zip((src, dst), jumps, strict=True):
        print("jumps", [(hex(p), ins[p].bytes.hex(), ins[p].op_str) for p in sorted(pcs)])
    sites = [(a, b) for a, b in sorted(pairs.items()) if b in d.SITES]
    for a, b in sites:
        r, = [r for r in refs if r["offset"] == a+src[a].size-4]
        print("field", hex(a), hex(A+b), hex(d.SITES[b][0]), r["kind"], r["addend"], r["symbol"])
    plain = [(a, b) for a, b in pairs.items() if b not in d.SITES and not dst[b].mnemonic.startswith("j")]
    need(len(plain) == 131, "plain instructions")
    print("identical non-branch non-field instructions", len(plain),
          "bytes", sum(src[a].size for a, _ in plain))
    if length == 776:
        need(frame["cfa"] != native["cfa"], "earlier product changes epilogue PC")
    else:
        need(all(frame[k] == native[k] for k in frame if k not in ("start", "range")), "unwind")
    if delta:
        need(code[0x1c1:0x1c9].hex() == "0f8069ffffffeb8f" and
             raw[0x1c1:0x1c8].hex() == "7195e968ffffff", "product arms")
        need(all(a == b+(b >= 0x1c8) for a, b in pairs.items()), "single shift")
        need(jumps[0] == {p+(p >= 0x1c8) for p in jumps[1]-{0x1c3}} | {0x1c7}, "jump shift")
        different = {i for i in range(449) if code[i] != raw[i]}
        operands = {r["offset"]+k for r in refs if r["offset"] < 449 for k in range(4)}
        need((len(different), len(operands), len(different & operands)) == (35, 24, 23),
             "prefix differences")
        print("raw prefix", 449-len(different), "/ 449")
    release.paths(code, (0x137, 0x142, 0x16b if length == 776 else 0x15b), call)
    data, funcs, name = release.local(root/"libside.a", code, refs, call)
    drop = release.drop
    body, fields = funcs[name]
    need(len(body) == helper, "drop extent")
    if helper == 842:
        rows = {drop.OUT: (name, body, fields)}
        for a, marker in [(drop.IO, "std..io..error..Error"), (drop.INNER, "errors..tm..T")]:
            child, = {r["symbol"].removeprefix(".text.") for r in fields if marker in r["symbol"]}
            rows[a] = (child, *funcs[child])
        drop.compare(t, node, data, rows)
    controls(code, raw, refs)


def main():
    t, node = elf.Target(), uw.load_target()
    raw = t.read(A, t.fde_extent(A))
    print("RE-007 #3916 #115", elf.TARGET_SHA256, hex(A), hex(A+len(raw)))
    print("target", elf.sha(raw), raw.hex(), "CFA", node.frame(A)["cfa"].hex())
    print(*link.LIB)
    print(*link.SIDE)
    args = events.deps()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        check(t, node, args, Path(tmp)/"plain", [CSE], False, 776, 0x282, 842)
        check(t, node, args, Path(tmp)/"early", [CSE, d.FLAGS[0]], False, 786, 0x1d4, 864)
        flags = [CSE, "-Cllvm-args=-machine-sink-split-probability-threshold=100"]
        check(t, node, args, Path(tmp)/"explicit", flags, True, 784, 0x28a, 842)


if __name__ == "__main__":
    main()
