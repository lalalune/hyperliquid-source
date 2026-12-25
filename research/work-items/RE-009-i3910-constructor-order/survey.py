#!/usr/bin/env python3
"""Node #115, RE-009. Disjoint witnesses for the four RPC group operands."""
from bisect import bisect_right
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import json
import re
import struct

import capstone
from elftools.elf.elffile import ELFFile

assert __debug__
HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GROUP = 0x5b57a00
SIZE = 326
ELF = Path("artifacts/node/115/hl-node")
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sha(buf):
    return sha256(buf).hexdigest()


def word(buf, off):
    return struct.unpack_from("<i", buf, off)[0]


def only(items):
    item, = items
    return item


def blocked(original, fill):
    """The predictor receives a different byte string, never the original."""
    text = ELFFile(BytesIO(original)).get_section_by_name(".text")
    off = GROUP - text["sh_addr"] + text["sh_offset"]
    return original[:off] + bytes([fill])*SIZE + original[off+SIZE:]


class Hidden:
    def __init__(self, image):
        elf = ELFFile(BytesIO(image))
        self.segs = [(p["p_vaddr"], p["p_vaddr"]+p["p_filesz"], p["p_offset"]-p["p_vaddr"])
                     for p in elf.iter_segments() if p["p_type"] == "PT_LOAD"]
        self.image = image
        self.start = elf.get_section_by_name(".text")["sh_addr"]
        self.text = elf.get_section_by_name(".text").data()
        hdr = elf.get_section_by_name(".eh_frame_hdr")
        h, base = hdr.data(), hdr["sh_addr"]
        assert h[:4] == b"\1\x1b\3\x3b"
        self.fde = {base + pc: base + f for pc, f in struct.iter_unpack("<ii", h[12:])}
        assert len(self.fde) == word(h, 8) == 135313
        self.starts = sorted(self.fde)
        self.length = {}
        for pc, f in self.fde.items():
            record = self.read(f, 16)
            assert f+8+word(record, 8) == pc
            self.length[pc] = word(record, 12)
        assert self.length[GROUP] == SIZE

    def read(self, addr, n):
        assert addr+n <= GROUP or addr >= GROUP+SIZE, "withheld group"
        off = only(addr+d for a, b, d in self.segs if a <= addr and addr+n <= b)
        return self.image[off:off+n]

    def call(self, at):
        b = self.read(at, 5)
        assert b[0] in (0xe8, 0xe9)
        return at+5+word(b, 1)

    def family(self, shape):
        model = bytes.fromhex(shape["body"])
        n = len(model)
        hits = {}
        for pc, length in self.length.items():
            if n != length or pc == GROUP:
                continue
            code = self.read(pc, n)
            trial = bytearray(code)
            edges = {}
            for i, _, _ in shape["fields"]:
                edges[i] = pc+i+4+word(code, i)
                trial[i:i+4] = bytes(4)
            if trial != model:
                continue
            # Verify the complete exception data, keeping CIE distance and
            # PC-relative code/LSDA/personality references separate.
            f = self.fde[pc]
            fde = self.read(f, word(self.read(f, 4), 0)+4)
            assert fde[:4].hex() == shape["fde_head"]
            tail = bytes.fromhex(shape["fde_tail"])
            assert fde[12:17] == tail[4:9] and fde[21:] == tail[13:]
            cie_at = f+4-word(fde, 4)
            cie = self.read(cie_at, len(bytes.fromhex(shape["cie"])))
            expected = bytes.fromhex(shape["cie"])
            assert cie[:19] == expected[:19] and cie[23:] == expected[23:]
            lsda_at = f+17+word(fde, 17)
            lsda = self.read(lsda_at, len(bytes.fromhex(shape["lsda"])))
            assert lsda.hex() == shape["lsda"]
            hits[pc] = dict(edges=edges, fde=f, lsda=lsda_at, code_sha256=sha(code))
        return hits

    def callers(self, members):
        # Conservative E8/E9 sweep over every byte, followed by full-FDE
        # decoding. The whole group has already been removed from this buffer.
        seen = defaultdict(list)
        decoded = {}
        for m in re.finditer(b"[\xe8\xe9]", self.text):
            off = m.start()
            if off+5 > len(self.text):
                continue
            site = self.start+off
            dest = site+5+word(self.text, off+1)
            if dest not in members:
                continue
            owner = self.starts[bisect_right(self.starts, site)-1]
            length = self.length[owner]
            if site+5 > owner+length:
                continue
            if owner not in decoded:
                code = self.read(owner, length)
                ins = list(MD.disasm(code, owner))
                assert ins[-1].address + ins[-1].size == owner+length
                decoded[owner] = {x.address: (ins[i-1], x) for i, x in enumerate(ins) if i}
            if site not in decoded[owner]:
                continue
            previous, instruction = decoded[owner][site]
            assert instruction.mnemonic in ("call", "jmp") and instruction.size == 5
            assert int(instruction.op_str, 16) == dest
            seen[dest].append((owner, length, site-owner, previous.mnemonic + " " + previous.op_str))
        return seen


# Each pair is normal/unwind. The 160-byte destructor also releases its first
# field without an offset. The additional EVM builder visits only two lanes.
SITES = {
    0x120: {0xf8: (0x64, 0xd7), 0x1f0: (0x70, 0xf3)},
    0xa0: {0: (7,), 0x908: (0x13, 0x64), 0x1210: (0x1f, 0x70)},
    0x1d1: {0x908: (0x59, 0x173), 0x1210: (0x65, 0x18f)},
    0x50a: {0x908: (0x5d, 0x353), 0x1210: (0x69, 0x3d7)},
}


def classify(node, releases, writer):
    refs = node.callers(releases)
    groups = defaultdict(dict)
    for pc, r in releases.items():
        e = r["edges"]
        assert e[60] == e[112] and e[85] == e[135]
        r.update(writer=e[60], tree=e[85], refs=refs[pc])
        if e[60] == writer:
            assert not refs[pc]
            continue
        by_parent = defaultdict(list)
        for owner, n, off, prev in refs[pc]:
            if owner == 0x38c2690:
                assert n == 0x3ae and (off, prev) in (
                    (0x352, "lea rdi, [rsp + 0x2c68]"), (0x367, "lea rdi, [rsp + 0x45a0]"))
                continue
            by_parent[(owner, n)].append((off, prev))
        (owner, n), sites = only(by_parent.items())
        kind = only(k for k, offsets in SITES[n].items() if tuple(x[0] for x in sites) == offsets)
        assert all(line == (f"lea rdi, [rbx + {kind:#x}]" if kind else "mov rbx, rdi") for _, line in sites)
        assert kind not in groups[owner]
        groups[owner][kind] = pc
        r.update(parent=owner, receiver=kind, family="archive" if n == 288 else "state-layout")
    for owner, slots in groups.items():
        n = node.length[owner]
        assert set(slots) == set(SITES[n])
        owner_writer = only({releases[x]["writer"] for x in slots.values()})
        if n == 288:
            # Inlined first route uses this writer twice. Both receipt tails
            # and both out-of-line members select that same writer.
            assert all(node.call(owner+i) == owner_writer for i in (0x49, 0x9f, 0xb2, 0x10d))
            t = releases[slots[248]]["tree"]
            assert t == node.call(owner+0x58) == node.call(owner+0xcb)
            assert t != releases[slots[496]]["tree"]
            assert node.read(owner+0x77, 7) == bytes.fromhex("483b83e8020000")
        elif n == 465:
            assert node.call(owner+0x3e) == owner_writer
        elif n == 1290:
            assert node.call(owner+0x42) == owner_writer
    return groups


def learn(rows):
    """Use no target ordering, addresses, or kind names to fix the sign."""
    signs = {pc > r["writer"] for pc, r in rows if r["receiver"] == 248}
    positive = only(signs)
    assert all(pc != r["writer"] and ((pc > r["writer"]) == positive) == (r["receiver"] == 248)
               for pc, r in rows)
    return positive


def by_writer(releases, anchor, short_tree, long_tree):
    training = [(pc, r) for pc, r in releases.items() if r["writer"] != anchor]
    held = {pc: r for pc, r in releases.items() if r["writer"] == anchor}
    positive = learn(training)
    writers = sorted({r["writer"] for _, r in training})
    for omit in writers:
        inferred = learn([(pc, r) for pc, r in training if r["writer"] != omit])
        assert all(((pc > omit) == inferred) == (r["receiver"] == 248)
                   for pc, r in training if r["writer"] == omit)
    blocks = only(pc for pc, r in held.items() if r["tree"] == short_tree)
    pair = {pc for pc, r in held.items() if r["tree"] == long_tree}
    assert len(held) == 3 and len(pair) == 2 and anchor not in held and (blocks > anchor) != positive
    numbers = only(pc for pc in pair if (pc > anchor) == positive)
    txs = only(pair - {numbers})
    return dict(archive_second_above_writer=positive, train=len(training), folds=len(writers),
                blocks=blocks, numbers=numbers, txs=txs)


def predict(node, router_shape, release_shape):
    routers = node.family(router_shape)
    releases = node.family(release_shape)
    assert len(routers) == 6 and len(releases) == 31
    labelled = {}
    for name, kind, ins in (("ACCOUNTS", 26, 0x38c284a), ("CONTRACTS", 27, 0x38c287c),
                            ("STORAGE", 28, 0x38c28ae), ("BLOCKS", 23, 0x51d04e1)):
        move = node.read(ins-8, 8)
        assert move == bytes([0xbe, kind, 0, 0, 0, 0x4c, 0x89, 0xe2 if kind == 23 else 0xea])
        labelled[name] = node.call(ins)
    assert len(set(labelled.values())) == 4 and set(labelled.values()).issubset(routers)
    assert node.call(0x51d04f9) == GROUP
    pair = sorted(set(routers)-set(labelled.values()))
    assert len(pair) == 2 and routers[pair[0]]["edges"] == routers[pair[1]]["edges"]
    blocks = routers[labelled["BLOCKS"]]["edges"]
    assert [i for i in blocks if blocks[i] != routers[pair[0]]["edges"][i]] == [1038]
    writer = node.call(0x5b0de90+0x30)
    groups = classify(node, releases, writer)
    rule = by_writer(releases, writer, blocks[1038], routers[pair[0]]["edges"][1038])
    assert releases[rule["numbers"]]["edges"] == releases[rule["txs"]]["edges"]
    return dict(target=TARGET, routers=routers, releases=releases, groups=groups, labelled=labelled,
                writer=writer, unordered=pair, release_inference=rule)

def independent_widths(node, evidence):
    # The B-tree leaf counter is indexed by 10 + 11 * entry width. Check
    # all ten distinct target tree drops, not just the two RPC releases.
    drops = evidence["releases"]
    writer = evidence["writer"]
    assert node.length[0x5b0de90] == 194
    calls = {i.address - 0x5b0de90: i for i in MD.disasm(node.read(0x5b0de90, 194), 0x5b0de90)}
    assert all(calls[off].mnemonic == "call" and node.call(0x5b0de90+off) == writer
               for off in (0x30, 0x90))
    assert node.length[writer] == 360
    def width(tree):
        assert node.length[tree] == 849
        ins = node.read(tree+89, 7)
        assert ins[:3] == b"\x0f\xb7\x8f"
        stride, extra = divmod(word(ins, 3)-10, 11)
        assert extra == 0 and stride in (32, 36, 48, 72)
        return stride
    observed = {v["tree"] for v in drops.values()}
    assert len(observed) == 10
    roles = {0: 36, 248: 48, 496: 32, 0x908: 48, 0x1210: 72}
    training = [(a, v) for a, v in drops.items() if v["writer"] != writer]
    assert all(width(v["tree"]) == roles[v["receiver"]] for a, v in training)
    infer = evidence["release_inference"]
    tree = drops[infer["numbers"]]["tree"]
    assert width(tree) == width(drops[infer["txs"]]["tree"]) == 48
    assert width(drops[infer["blocks"]]["tree"]) == 32
    for name, stride in (("ACCOUNTS", 36), ("CONTRACTS", 48), ("STORAGE", 72), ("BLOCKS", 32)):
        assert width(evidence["routers"][evidence["labelled"][name]]["edges"][1038]) == stride
    assert all(evidence["routers"][pc]["edges"][1038] == tree for pc in evidence["unordered"])
    for label, keep in (("same 48-byte width", lambda r: width(r["tree"]) == 48),
                        ("same tree address", lambda r: r["tree"] == tree),
                        ("same writer length", lambda r: node.length[r["writer"]] == 360)):
        subset = [(pc, v) for pc, v in training if keep(v)]
        count = sum(r["receiver"] == 248 for _, r in subset)
        assert 1 < count < len(subset)
        assert learn(subset) == infer["archive_second_above_writer"]
        print("independent restriction", label, "consistent", len(subset), "including", count, "second releases")
