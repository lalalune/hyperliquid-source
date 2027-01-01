"""Compare #115 query cleanup from Rust objects. No code from either ELF runs."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require
from elf_index import sections
from fde_extents import eh_frame_records, uleb

NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-info-query-cleanup-"
# Arm, timed closure, wrapped drop, two independent unwrapped drops, iterator.
ARMS = [
    ("perpCategories", 0x2A3F080, 0x29E7F70, 0x29F0EF0, 0x29E3B90, 0x2440700),
    ("perpConciseAnnotations", 0x2A46780, 0x29E87B0, 0x29F2330, 0x29E4F10, 0x2442070),
    ("tokenConciseAnnotations", 0x2A5B250, 0x29E8B80, 0x29F2510, 0x29E51A0, 0x2443690),
]
VALUE, TREE_VALUE = 0x24B5AE0, 0x2439C80
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        if path == NODE:
            require(sha(self.data) == SHA, "node digest")
        self.sections = sections(self.data)
        self.frames = {}
        for row in eh_frame_records(self.data)[1]:
            self.frames.setdefault(row["start"], []).append(row)

    def read(self, va, n, name):
        s, = [s for s in self.sections if s["name"] == name and
              s["address"] <= va and va + n <= s["address"] + s["size"]]
        start = s["offset"] + va - s["address"]
        return self.data[start:start+n]

    def frame(self, va):
        row, = self.frames[va]
        return row

    def code(self, va):
        return self.read(va, self.frame(va)["end"] - va, ".text")

    def instructions(self, va):
        body = self.code(va)
        insns = list(MD.disasm(body, va))
        require(insns[-1].address + insns[-1].size == va + len(body), "incomplete decode")
        return insns

    def cfi(self, va):
        f = self.frame(va)
        n = int.from_bytes(self.read(f["fde"], 4, ".eh_frame"), "little") + 4
        b = self.read(f["fde"], n, ".eh_frame")
        require(b[16] == (4 if f["lsda"] else 0), "unexpected FDE augmentation")
        return b[17+b[16]:]

    def sites(self, va):
        p = self.frame(va)["lsda"]
        if not p:
            return [], ""
        b = self.read(p, 128, ".gcc_except_table")
        require(b[0] == 255, "LPStart")
        i = 2 if b[1] == 255 else uleb(b, 2, len(b))[1]
        require(b[i] == 1, "expected ULEB call sites")
        n, i = uleb(b, i+1, len(b))
        end, sites = i+n, []
        while i < end:
            row = []
            for _ in range(4):
                value, i = uleb(b, i, end)
                row.append(value)
            sites.append(row)
        require(i == end, "LSDA extent")
        return sites, b[:end].hex()


def objects(build):
    result = {}
    for path in sorted((build / "release/deps").glob("query_cleanup-*.query_cleanup.*.rcgu.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            s = elf.get_section(sym["st_shndx"])
            rel = elf.get_section_by_name(".rela" + s.name)
            if not rel:
                continue
            fields = []
            for r in rel.iter_relocations():
                name = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"]).name
                fields.append(dict(offset=r["r_offset"], kind=r["r_info_type"],
                                   addend=r["r_addend"], width=4, symbol=name))
            require(sym.name not in result, "use a clean build directory")
            require(sym["st_value"] == 0 and sym["st_size"] == s["sh_size"], "section extent")
            result[sym.name] = s.data(), fields
    return result


def direct(insn):
    require(insn.mnemonic in ("call", "jmp") and insn.operands[0].type == capstone.CS_OP_IMM,
            "expected direct edge")
    return insn.operands[0].imm


def peer(node, addr):
    """Recover the five destinations from a separate unwrapped cleanup."""
    require(len(node.code(addr)) == 110, "peer size")
    edges = []
    for ins in node.instructions(addr):
        if ins.mnemonic not in ("call", "jmp"):
            continue
        op = ins.operands[0]
        if op.type == capstone.CS_OP_MEM:
            require(op.mem.base == capstone.x86.X86_REG_RIP, "RIP-relative slot")
            edges.append(ins.address + ins.size + op.mem.disp)
        else:
            edges.append(direct(ins))
    require(edges[2:] == [0x64DF4A0, 0x64DF4A0, 0x63F0A50], "deallocation and unwind")
    return edges


def place(obj, va, targets):
    raw, fields = obj
    require(len(fields) == len(targets), "wrong reference count")
    out = bytearray(raw)
    for r, dest in zip(fields, targets):
        off = r["offset"]
        require(r["kind"] == (9 if r["symbol"] == "_rjem_sdallocx" else 4)
                and r["addend"] == -4 and raw[off:off+4] == bytes(4), "relocation form")
        struct.pack_into("<i", out, off, dest + r["addend"] - (va + off))
    return bytes(out)


def compare_one(node, sym, obj, va, targets):
    raw, fields = obj
    candidate = place(obj, va, targets)
    actual = node.code(va)
    require(candidate == actual, f"placed comparison {va:#x}")
    # A wrong address must fail even when a relocation-only check would pass.
    for i in range(len(fields)):
        altered = targets.copy()
        altered[i] += 1
        require(place(obj, va, altered) != actual, "wrong destination accepted")
    for i in range(len(candidate)):
        changed = bytearray(candidate)
        changed[i] ^= 1
        require(changed != actual, "corruption accepted")
    require(candidate != node.read(va+1, len(candidate), ".text"), "shifted extent")
    return candidate, dict(frame=node.frame(va), symbol=sym, compiler_hex=raw.hex(),
                           target_sha256=sha(actual), linked_sha256=sha(candidate),
                           fields=fields, destinations=[hex(v) for v in targets],
                           unplaced=compare(raw, actual, fields))


def census(build):
    node = Image(NODE)
    rebuilt = Image(build / "release/query_cleanup")
    syms = ELFFile(io.BytesIO(rebuilt.data)).get_section_by_name(".symtab")
    linked = {s.name: s["st_value"] for s in syms.iter_symbols()}
    objs = objects(build)
    query = json.loads((HERE.parent / "RE-015-node115-info-api-query-map/query-map.json").read_text())
    require(query["target_sha256"] == SHA, "map target")
    records, helpers, blob = [], [], bytearray()

    def register(label, va, sym, targets, proof):
        code, row = compare_one(node, sym, objs[sym], va, targets)
        rebuilt_va = linked[sym]
        require(len(rebuilt.code(rebuilt_va)) == len(code), "linked extent")
        cfi, other = node.cfi(va), rebuilt.cfi(rebuilt_va)
        require(cfi == other or other == cfi + bytes(4) or cfi == other + bytes(4), "CFI")
        sites, table = node.sites(va)
        require((sites, table) == rebuilt.sites(rebuilt_va), "LSDA")
        row.update(label=label, offset=len(blob), xrefs=proof, call_sites=sites,
                   table_hex=table, cfi_hex=cfi.hex(), rebuilt_cfi_hex=other.hex())
        records.append(row)
        blob.extend(code)

    value_sym, = [s for s in objs if "drop_in_place$LT$query_cleanup..Annotation$GT$" in s]
    value_sites = []
    for name, caller, va, first, second, iterator in ARMS:
        arm, = [a for a in query["arms"] if a["name"] == name]
        wrapper, = arm["inner"][0]["wrappers"]
        wrap = int(wrapper["fde"], 16)
        calls = [hex(i.address) for i in node.instructions(wrap) if i.mnemonic == "call"
                 and i.operands[0].type == capstone.CS_OP_IMM and direct(i) == caller]
        require(calls and len(node.code(caller)) == 1639, "wrapper to closure")
        insns = {i.address-caller: i for i in node.instructions(caller)}
        refs = {hex(caller+off): hex(direct(insns[off])) for off in (0x5ba, 0x5d2, 0x5e7, 0x5f6)}
        require(list(refs.values()) == list(map(hex, [va, first, first, second])), "cleanup calls")
        pads = [r for r in node.sites(caller)[0] if r[2] == 0x5b2]
        require(pads and insns[0x5b5].op_str == "rdi, [rsp + 0x40]", "landing pad")
        targets = peer(node, first)
        require(targets == peer(node, second), "peer disagreement")
        sym, = [s for s in objs if "drop_in_place$LT$query_cleanup..Timed" in s
                and ("Annotation" in s) == (name != "perpCategories")
                and ("$LP$u64" in s) == name.startswith("token")]
        fields = objs[sym][1]
        tree, deque = fields[0]["symbol"], fields[1]["symbol"]
        require("BTreeMap" in tree and "VecDeque" in deque and
                [f["symbol"] for f in fields[2:]] == ["_rjem_sdallocx"]*2 + ["_Unwind_Resume"],
                "compiler call roles")
        register(name + " timed result drop", va, sym, targets,
                 dict(wrapper=hex(wrap), calls=calls, closure=hex(caller), landing_sites=pads, drops=refs))

        for helper, dest in [(tree, targets[0]), (deque, targets[1])]:
            destinations = []
            for field in objs[helper][1]:
                callee = field["symbol"]
                if callee == "_rjem_sdallocx":
                    addr = targets[2]
                elif "dying_next" in callee:
                    addr = iterator
                elif callee == value_sym:
                    addr = VALUE
                    value_sites.append(hex(dest+field["offset"]-1))
                else:
                    require("drop_key_val..Dropper" in callee and "Annotation" in callee, "tree value")
                    addr = TREE_VALUE
                destinations.append(addr)
            helpers.append(compare_one(node, helper, objs[helper], dest, destinations)[1])

    require(len(value_sites) == 4, "two deque halves per annotation specialization")
    register("concise annotation value drop", VALUE, value_sym, [0x64DF4A0]*4, value_sites)
    # Keep the tree's distinct Dropper and its failed comparison visible.
    tree_sym, = [s for s in objs if "drop_key_val..Dropper" in s and "Annotation" in s]
    raw = objs[tree_sym][0]
    require(len(raw) == 176 and len(node.code(TREE_VALUE)) == 173, "tree control")
    twin = place(objs[value_sym], TREE_VALUE, [0x64DF4A0]*4)
    require(twin == node.code(TREE_VALUE), "tree layout peer")
    doc = dict(target_sha256=SHA, records=records, unregistered_helpers=helpers,
               tree_control=dict(symbol=tree_sym, compiler_hex=raw.hex(), frame=node.frame(TREE_VALUE),
                                 alternate_layout_sha256=sha(twin)),
               sources={f: sha((HERE/f).read_bytes()) for f in ["Cargo.lock", "Cargo.toml", "src/main.rs"]})
    return json.dumps(doc, indent=2, sort_keys=True) + "\n", bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for r in records:
        f = r["frame"]
        windows.append(dict(id=WINDOW_PREFIX + format(f["start"], "x"), component="info-api",
                            label=r["label"], target="node115", start=f["start"], end=f["end"],
                            target_body_sha256=r["target_sha256"], evidence=evidence,
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 FDE, decoded cleanup calls, rustc 1.95.0 symbol and CFI",
                            source=dict(path=source, encoding="binary", offset=r["offset"],
                                        body_sha256=r["linked_sha256"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    report, bodies = census(args.build)
    for name, content in [("census.json", report.encode()), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, "replay drift: " + name)
        print(name, sha(content))
    doc = json.loads(report)
    print("node115", SHA)
    for row in doc["records"] + doc["unregistered_helpers"]:
        print(hex(row["frame"]["start"]), row["unplaced"]["raw_equal_bytes"], "equal before placement,",
              row["unplaced"]["bytes"], "equal after,", len(row["fields"]), "fields")
    print("4 windows,", len(bodies), "bytes. Helpers, tree twin and negative control excluded.")
