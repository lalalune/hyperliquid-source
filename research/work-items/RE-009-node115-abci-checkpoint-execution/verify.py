"""Read only the pinned #115 ELF and registered rebuild evidence. Never load the node."""
from collections import Counter
from functools import cache
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require
from elf_index import unwind_index
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Target:
    def __init__(self):
        self.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        require(sha(self.data) == SHA, "different target")
        sections, index = unwind_index(self.data)
        _, fdes = eh_frame_records(self.data, sections)
        self.sections = [s for s in sections if s["flags"] & 2]
        self.fdes = {r["start"]: r for r in fdes}
        self.index = {(r["start"], r["fde"]) for r in index}
        self.relative = {}
        rela = next(s for s in sections if s["name"] == ".rela.dyn")
        for addr, info, addend in struct.iter_unpack("<QQq", self.read(rela["address"], rela["size"])):
            if info == 8:
                self.relative[addr] = addend
        self.decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.decoder.detail = True

    def section(self, addr):
        section, = [s for s in self.sections if 0 <= addr - s["address"] < s["size"]]
        return section

    def read(self, addr, size):
        s = self.section(addr)
        require(s["type"] != 8 and addr + size <= s["address"] + s["size"], hex(addr))
        pos = s["offset"] + addr - s["address"]
        return self.data[pos:pos + size]

    def body(self, start):
        row = self.fdes[start]
        require((start, row["fde"]) in self.index and self.section(start)["name"] == ".text", hex(start))
        return self.read(start, row["end"] - start)

    def disassemble(self, start, body):
        insns = list(self.decoder.disasm(body, start))
        require(sum(i.size for i in insns) == len(body), f"partial decode {start:#x}")
        return insns


def operands(insns, start, end):
    """External branch immediates and RIP-relative references, keyed by field offset."""
    result = {}
    for i in insns:
        if i.group(cs.CS_GRP_CALL) or i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type == X86_OP_IMM:
                dest = i.operands[0].imm
                if not start <= dest < end:
                    require(i.imm_size == 4, hex(i.address))
                    result[i.address + i.imm_offset - start] = i, dest
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                # Capstone 5.0.7 reports disp_size=2 on some 66-prefixed SIMD
                # forms. Verify the actual four-byte RIP displacement independently.
                field = i.bytes[i.disp_offset:i.disp_offset + 4]
                require(len(field) == 4 and int.from_bytes(field, "little", signed=True) == i.disp, hex(i.address))
                result[i.address + i.disp_offset - start] = i, i.address + i.size + i.disp
    return result


def mutations(target, start, source, body, rows):
    # Offset 0 is a non-relocation byte. An operand mutation can pass the
    # comparison, but must fail the independent destination readback.
    changed = bytes([body[0] ^ 1]) + body[1:]
    require(not compare(source, changed, rows)["relocation_qualified"], "opcode mutation passed")
    off = rows[0]["offset"]
    changed = bytearray(body)
    changed[off] ^= 1
    require(compare(source, changed, rows)["relocation_qualified"], "unexpected mask")
    def binding(data):
        return operands(target.disassemble(start, data), start, start + len(data))[off][1]
    require(binding(body) != binding(changed), "mutated destination missed")


def histories(target, tables):
    # Pair two native instantiations. This is never a source comparison.
    specs = [(0x5a03fa0, 0x4dd45c0, 0x4e2a530, 0x4de5ad0),
             (0x5a046f0, 0x4dce8b0, 0x4e2a4e0, 0x4de4a60)]
    forms = []
    for base, insert, step, split in specs:
        body = target.body(base)
        insns = target.disassemble(base, body)
        fields = operands(insns, base, base + len(body))
        calls = [d for i, d in fields.values() if i.mnemonic == "call"]
        require(calls == [insert] + [0x514dc20]*7 + [step]*43 +
                [split, 0x5248d30, 0x64df4a0, 0x63f0a50], "history call sequence")
        require(any(i.mnemonic == "cmp" and i.op_str == "rdx, 0x33" for i in insns), "threshold")
        normalized = bytearray(body)
        for off, (i, dest) in fields.items():
            normalized[off:off + 4] = bytes(4)
            tables["history"].append((hex(base), hex(i.address), hex(off), hex(dest)))
        forms.append((list(fields), normalized))
    require(forms[0] == forms[1] and len(forms[0][1]) == 1868, "history shape drift")
    print("history pair", len(forms[0][1]), "bytes each,", len(forms[0][0]),
          "PC-relative fields each, insert / 7 + 43 steps / split verified")


# Inclusive instruction-start ranges. Keep branch addresses and raw encodings
# so every projection can be checked without inferring code from a label.
SPANS = {
    0x5a04e40: [(0x5a04ec3, 0x5a04f59), (0x5a04fe9, 0x5a04fe9),
                (0x5a055a0, 0x5a055b0), (0x5a055f2, 0x5a0561d),
                (0x5a05649, 0x5a05654), (0x5a05770, 0x5a057b4),
                (0x5a057ed, 0x5a0584e), (0x5a05aad, 0x5a05abf),
                (0x5a05bd0, 0x5a05c14), (0x5a05c36, 0x5a05c69),
                (0x5a05cc8, 0x5a05d35), (0x5a05ea1, 0x5a05ee3),
                (0x5a05fc1, 0x5a05fff), (0x5a060d4, 0x5a060d4)],
    0x5483850: [(0x548386f, 0x54838fc), (0x5483e0e, 0x5483e1e)],
    0x58679a0: [(0x5867a94, 0x5867b02)],
    0x560dca0: [(0x560dcbc, 0x560dd35)],
    0x5867480: [(0x5867646, 0x5867686), (0x58676c0, 0x58676e2),
                (0x58676f0, 0x5867742), (0x5867860, 0x5867887)],
    0x54848e0: [(0x54848f1, 0x5484901), (0x5484961, 0x54849bf),
                (0x5484a26, 0x5484c1b)],
    0x564a680: [(0x564a680, 0x564a6df)],
    0x452aab0: [(0x452ac5b, 0x452ac61), (0x452ad40, 0x452ad4f)],
    0x457cf60: [(0x457d02f, 0x457d05b), (0x457d144, 0x457d18f)],
    0x54897e0: [(0x548beed, 0x548bf4b), (0x548c019, 0x548c04a), (0x548c1ff, 0x548c239)],
    0x5a07ec0: [(0x5a07ed7, 0x5a0801e), (0x5a08023, 0x5a080b9),
                (0x5a08240, 0x5a08267), (0x5a082b5, 0x5a08351),
                (0x5a084f2, 0x5a0854e)],
    0x548dad0: [(0x548db0f, 0x548db1a), (0x548dbc1, 0x548dbf9)],
    0x5afa3b0: [(0x5afa48e, 0x5afa514)],
    0x5a6db30: [(0x5a6db3f, 0x5a6db79), (0x5a6dbc0, 0x5a6dc49)],
}


def path_evidence(target, tables):
    # Each address here is an ELF-relative Rust Location in .data.rel.ro.
    for addr, name, line, column in [
        (0x64767d8, b"l1/src/abci/state.rs", 102, 40),
        (0x64ab040, b"node/src/hl_node.rs", 346, 66),
        (0x644d5c0, b"l1/src/abci/abci_hash.rs", 28, 37),
        (0x64aa290, b"l1/src/abci/abci_hash.rs", 28, 37),
    ]:
        require(target.section(addr)["name"] == ".data.rel.ro" and
                struct.unpack("<QII",target.read(addr+8,16)) == (len(name),line,column) and
                target.read(target.relative[addr],len(name)) == name, hex(addr))
    require(target.read(0x92a732, 43) == b"called `Result::unwrap()` on an `Err` value", "unwrap literal")
    require(target.relative[0x64e73d0] == 0x564a680, "restore wrapper slot")
    require(target.read(0x93a687, 6) == b"freeze" and target.read(0x458f30, 8) == b"periodic", "tokens")
    require(target.relative[0x64e7820] == 0x41c5140, "root digest slot")
    require(pow(0xd288ce703afb7e91, -1, 1 << 64) == 625 and
            (2**64-1)//10000 + 1 == 0x68db8bac710cc, "fixed cadence")
    ctor, = [r["start"] for r in target.fdes.values() if r["start"] <= 0x5a0901f < r["end"]]
    edges = {}
    for start, spans in {**SPANS, ctor: [(0x5a0901f, 0x5a0901f)]}.items():
        body = target.body(start)
        insns = target.disassemble(start, body)
        for i, dest in operands(insns, start, start+len(body)).values():
            edges[i.address] = dest
        for i in insns:
            if any(a <= i.address <= b for a, b in spans):
                tables["instructions"].append((hex(start), hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str))
    expected = {0x5a0901f:0x5a07ec0, 0x5a04fe9:0x5483850, 0x5a055b0:0x54897e0,
                0x548bf13:0x5afa1f0, 0x548bf4b:0x5afa030, 0x5a05c5e:0x4e3a020,
                0x5a0584e:0x4de4a60, 0x5a05ee3:0x4de5ad0, 0x5a05fc9:0x5a07ec0,
                0x5a07fce:0x548dad0, 0x548db1a:0x64e7820, 0x548dbf9:0x4e3a7a0,
                0x5a07fe5:0x5a03fa0, 0x5a0801e:0x5485a60, 0x5a080b9:0x452aab0, 0x5a08267:0x5a046f0,
                0x452ac61:0x457cf60, 0x452ad4f:0x457cf60, 0x5867ade:0x560dca0,
                0x560dce2:0x64e7ee8, 0x560dd0c:0x64e7ef0, 0x5867742:0x54848e0,
                0x5484b56:0x64e4f18, 0x5484ba8:0x64e7ee8, 0x5484be0:0x64e7ef0}
    for addr, dest in expected.items():
        require(edges.get(addr) == dest, f"call drift at {addr:#x}")


def audit(target, tables):
    registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    windows = {w["start"]:w for w in registry["windows"]
               if w["component"] == "abci" and "dependency" not in w}
    # Replay the original candidates after independent restore and visitor placements.
    for start, window in windows.items():
        if window["evidence"].split("/")[-2] in (
            "RE-009-node115-abci-restore-placement", "RE-009-node115-abci-visitor-placement",
            "RE-009-node115-abci-quorum-placement",
        ):
            windows[start] = {**window, **window["prior_candidate"]}
    # Pin this packet's set of candidates. Subsequent independent additions
    # should not change the denominator of this snapshot.
    # The follow-up hash comparison replaced the three shorter probes at
    # the same addresses. Retain this original negative result byte for byte.
    prior = (HERE / "superseded.json").read_bytes()
    require(sha(prior) == "d205f5e66e0293cbd4fee7ae72b534e304e1644ac8b2b28d8dd25c58414d300f",
            "superseded bridge records drift")
    for w in json.loads(prior):
        successor = w["id"].replace("node115-abci-", "node115-fp-abci-", 1)
        require(windows[w["start"]]["id"] == successor, "missing successor")
        windows[w["start"]] = w
    if (HERE / "ranges.tsv").exists():
        lines = (HERE / "ranges.tsv").read_text().splitlines()[1:]
        expected = {int(c[0], 16): c[5] for c in (line.split("\t") for line in lines) if c[5] != "-"}
        require(len(expected) == 104, "wrong candidate count")
        windows = {k: windows[k] for k in expected}
        require(all(w["id"] == expected[k] for k, w in windows.items()), "candidate changed")
    anchor_path = HERE.parent / "RE-009-node115-abci-closure/records.json"
    require(sha(anchor_path.read_bytes()) == "fc605a8c8673f9c798f9ae23cb765f9b2fc9caa3504135fb9f100385df7c650d",
            "diagnostic corpus drift")
    anchors = {int(r["start"],16):r for r in json.loads(anchor_path.read_bytes())["abci_src_fdes"]}

    @cache
    def evidence(path):
        data = (ROOT / path).read_bytes()
        require(sha(data) == registry["evidence_sha256"][path], path)
        return json.loads(data) if path.endswith(".json") else data

    totals = Counter()
    destinations = set()
    for start in sorted(windows.keys() | anchors.keys()):
        body = target.body(start)
        end = start + len(body)
        fields = operands(target.disassemble(start,body),start,end)
        row = anchors.get(start)
        name = "-"
        if row:
            require(int(row["end"],16) == end and row["size"] == len(body), hex(start))
            name = row["role"]
            totals["anchored_bytes"] += len(body)

        masks = {}
        identifier = raw = diffs = "-"
        if start in windows:
            w = windows[start]
            src = w["source"]
            require(w["target"] == "node115" and w["end"] == end and
                    w["target_body_sha256"] == sha(body), w["id"])
            require(src["encoding"] == "binary", w["id"])
            offset = src["offset"]
            source = evidence(src["path"])[offset:offset + src.get("length",len(body))]
            require(sha(source) == src["body_sha256"], w["id"])
            identifier = w["id"]
            if w.get("comparison_mode") == "extent-mismatch":
                require(len(source) != len(body) and "relocations" not in w, w["id"])
                totals["extent_mismatches"] += 1
                totals["unequal_target_bytes"] += len(body)
                raw = "extent-mismatch"
            else:
                ref = w["relocations"]
                if row:
                    totals["both_aligned_bytes"] += len(body)
                relocs = evidence(ref["path"])
                for key in ref["pointer"]:
                    relocs = relocs[key]
                cmp = compare(source, body, relocs)
                require(cmp["relocation_qualified"], w["id"])
                masks = {r["offset"]: r for r in relocs}
                require(masks.keys() == fields.keys(), f"{start:#x} unpaired {masks.keys() ^ fields.keys()}")
                if start == 0x564a680:
                    mutations(target, start, source, body, relocs)
                totals.update({k:cmp[k] for k in ("bytes", "raw_equal_bytes", "raw_equal",
                                                  "relocation_bytes", "relocation_qualified")})
                identifier, raw = w["id"], cmp["raw_equal_bytes"]
                diffs = ",".join(map(str,cmp["raw_difference_offsets"]))
        tables["ranges"].append((hex(start),hex(end),hex(target.fdes[start]["fde"]),sha(body),
                                 name,identifier,raw,diffs))
        for off, (insn, dest) in fields.items():
            disp = body[off:off+4]
            computed = insn.address + insn.size + int.from_bytes(disp,"little",signed=True)
            require(computed == dest, hex(insn.address))
            mask = masks.get(off,{})
            resolved = target.relative.get(dest, dest)
            destinations.add(dest)
            tables["operands"].append((hex(start),hex(insn.address),insn.mnemonic,off,disp.hex(),
                                       mask.get("kind","-"),mask.get("addend","-"),hex(dest),hex(resolved)))
            totals["masked" if mask else "no_source_mask"] += 1
    for addr in sorted(destinations):
        dest = target.relative.get(addr, addr)
        s = target.section(dest)
        if dest in target.fdes:
            body = target.body(dest)
            preview = sha(body)
            size = len(body)
        elif s["type"] == 8:
            preview, size = "-", 0
        else:
            size = min(16, s["address"] + s["size"] - dest)
            preview = target.read(dest, size).hex()
        tables["destinations"].append((hex(addr),target.section(addr)["name"],hex(dest),s["name"],
                                       size,"fde_sha256" if dest in target.fdes else "prefix",preview,
                                       windows.get(dest,{}).get("id","-")))
    print("ABCI windows",len(windows),"diagnostic FDEs",len(anchors),"both",len(windows.keys() & anchors.keys()))
    print(dict(sorted(totals.items())))
    require(totals["relocation_qualified"] == 101 and totals["extent_mismatches"] == 3,
            "ABCI candidate count drift")
    print("restore opcode corruption rejected, masked operand corruption detected by destination readback")


def main():
    print("node115", SHA, "capstone", cs.__version__)
    target = Target()
    headers = {
        "ranges":"start end fde target_sha256 diagnostic_role registry_id raw_equal_bytes differing_offsets",
        "operands":"start instruction mnemonic field_offset le_disp32 kind addend effective_va resolved_va",
        "destinations":"effective_va section resolved_va resolved_section bytes evidence_kind evidence abci_window",
        "history":"start instruction field_offset effective_va",
        "instructions":"start instruction encoding mnemonic operands",
    }
    tables = {k: [v.split()] for k,v in headers.items()}
    path_evidence(target,tables)
    histories(target,tables)
    audit(target,tables)
    for name, rows in tables.items():
        path = HERE / (name + ".tsv")
        data = "".join("\t".join(map(str,row))+"\n" for row in rows).encode()
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, name + " drift")
        print(name, len(rows)-1, sha(data))


if __name__ == "__main__":
    main()
