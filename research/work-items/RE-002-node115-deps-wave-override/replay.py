"""RE-002 #3929. Connector override search, duplicate panic and callback bodies."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from fde_extents import fde_extents
from elf_index import sections

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLER = 0x2e7c100
TARGETS = {341: 0x2e7ed70, 23: 0x2e97b10, 344: 0x2e7ec10, 241: 0x2e7c000}
PATTERN = b"\x12two matching urls \xc0\x01 \xc0\x01 \xc0\0"


def extract(folder):
    from elftools.elf.elffile import ELFFile
    result = {}
    helpers = {}
    for p in folder.glob("connector_probe.connector_probe*.rcgu.o"):
        with p.open("rb") as f:
            elf = ELFFile(f)
            for section in elf.iter_sections():
                if not section.name.startswith(".text"):
                    continue
                name = section.name
                if not any(k in name for k in ("simd_contains", "Option$LT$T$GT$$u20$as",
                                                "fmt..Display", "6select6select", "42_$LT$$RF$T$u20$as$u20$core..fmt..Debug")):
                    continue
                data = section.data()
                rel = elf.get_section_by_name(".rela"+name)
                fields = []
                if rel:
                    for entry in rel.iter_relocations():
                        sym = elf.get_section(rel["sh_link"]).get_symbol(entry["r_info_sym"])
                        label = sym.name or elf.get_section(sym["st_shndx"]).name
                        fields.append(dict(offset=entry["r_offset"], kind=entry["r_info_type"],
                                           addend=entry["r_addend"], symbol=label))
                if "42_$LT$$RF$T$u20$as$u20$core..fmt..Debug" in name:
                    helpers[name.removeprefix(".text.")] = dict(section=name, body=data.hex(), relocations=fields)
                    continue
                require(len(data) not in result, "ambiguous compiler body")
                result[len(data)] = dict(section=name, body=data.hex(), relocations=fields)
    caller, = [v for k, v in result.items() if k not in TARGETS]
    refs = [f["symbol"] for f in caller["relocations"]]
    require(sum("simd_contains" in r for r in refs) == 6 and refs.count("bcmp") >= 1, "search code")
    fmt = [r.removeprefix(".text.") for r in refs if "fmt..Display" in r or "Option$LT$T$GT$$u20$as" in r]
    require(fmt == [result[n]["section"].removeprefix(".text.") for n in (341, 23, 344)], "panic arguments")
    for size, role in [(341, "key"), (344, "map")]:
        sym, = {f["symbol"] for f in result[size]["relocations"] if f["kind"] == 4}
        result[role] = helpers[sym]
    return {str(k): v for k, v in result.items() if k != len(bytes.fromhex(caller["body"]))}


def check_dispatch(raw):
    # Instruction addresses and AT&T operands are kept in the output.
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.syntax = capstone.CS_OPT_SYNTAX_ATT
    instructions = {a: (name, args, n) for a, n, name, args in decoder.disasm_lite(raw, CALLER)}
    require(sum(i[2] for i in instructions.values()) == len(raw), "incomplete decode")
    selected = {}
    for a, expected in {
        0x2e7c132: "$2, 0x1a0(%rsp)", 0x2e7c141: "$1, 0x20(%rcx)",
        0x2e7c150: "0x28(%rcx), %rax", 0x2e7c154: "0x38(%rcx), %rsi",
        0x2e7c17d: "0x30(%rcx), %r12", 0x2e7c186: "8(%rcx), %r9",
        0x2e7c18a: "0x10(%rcx), %r10", 0x2e7c1fd: "0x272(%rbp), %ecx",
        0x2e7c240: "0x278(%rbp), %rbp", 0x2e7c2d0: "0x160(%rbp), %r13",
        0x2e7c2e3: "0x270(%rbp), %r12d", 0x2e7c3bd: "(%r12, %r12, 2), %rax",
        0x2e7c3c1: "0x168(, %rax, 8), %rcx", 0x2e7c3dc: "0x178(%r13, %rax, 8), %r8",
        0x2e7c3ed: "0x170(%r13, %rax, 8), %r11", 0x2e7c3f5: "%r10, %r8",
        0x2e7c410: "%al, (%r9, %rcx)", 0x2e7c47a: "$0x21, %r8",
        0x2e7ceb0: "$0, 0x20(%rsp)", 0x2e7cebc: "$5, %r12",
        0x2e7cecb: "%rdi, 0x158(%rsp)", 0x2e7ced3: "(%r13), %xmm0",
        0x2e7ced9: "0x10(%r13), %xmm1", 0x2e7cedf: "%xmm0, 0x1a0(%rsp)",
        0x2e7cee8: "%xmm1, 0x1b0(%rsp)", 0x2e7d3e7: "0x158(%rsp), %rax",
        0x2e7d406: "0x198(%rsp), %rax", 0x2e7d425: "0x188(%rsp), %rax",
    }.items():
        name, args, n = instructions[a]
        require(args == expected, f"operand {a:#x}: {args}")
        selected[a] = [name, args]
    for a, op, dest in ((0x2e7c145, "jne", 0x2e7cef6), (0x2e7c3e7, "je", 0x2e7ceb0),
                        (0x2e7c414, "je", 0x2e7ceb0), (0x2e7c430, "jne", 0x2e7c1e0),
                        (0x2e7ceaa, "je", 0x2e7c1e0), (0x2e7ceb6, "jne", 0x2e7d3e7)):
        require(instructions[a][:2] == (op, hex(dest)), "branch")
        selected[a] = [op, dest]
    for a, addr in ((0x2e7c442, 0x64df9f8), (0x2e7d3f7, TARGETS[341]), (0x2e7d416, TARGETS[23]),
                    (0x2e7d435, TARGETS[344]), (0x2e7d444, 0x44be0e), (0x2e7d44b, 0x645a110),
                    (0x2e7d45a, 0x64df6b8)):
        op, args, n = instructions[a]
        require("(%rip)" in args and a+n+struct.unpack_from("<i", raw, a+n-CALLER-4)[0] == addr, "RIP")
        selected[a] = [op, args, addr]
    for dest, count in ((TARGETS[241], 6), (0x2e7d9e0, 4)):
        calls = [a for a, (op, args, _) in instructions.items() if op == "callq" and args == hex(dest)]
        require(len(calls) == count, "callee")
        for a in calls:
            selected[a] = ["callq", dest]
    return selected


def bind(row, start, peer):
    code = bytearray.fromhex(row["body"])
    field, = row["relocations"]
    slot = peer.get("target", peer.get("destination"))
    require(field["symbol"] == peer["symbol"] and field["kind"] == 9
            and field["offset"] == 19 and field["addend"] == -4
            and code[19:] == bytes(4), "independent binding")
    struct.pack_into("<i", code, 19, slot - (start + 23))
    return code


def replay(src):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == NODE, "node digest")
    secs = {s["name"]: s for s in sections(data)}

    def read(name, a, n):
        s = secs[name]
        i = a - s["address"]
        require(0 <= i <= s["size"] - n, "extent")
        p = s["offset"] + i
        return data[p:p+n]

    rela = secs[".rela.dyn"]
    slots = {a: v for a, t, v in struct.iter_unpack("<QQq", read(
        ".rela.dyn", rela["address"], rela["size"])) if t == 8}
    path = b"z_forks/hyper-fork/src/client/connect/http.rs"
    require(read(".rodata", slots[0x645a110], len(path)) == path
            and struct.unpack("<QII", read(".data.rel.ro", 0x645a118, 16)) == (len(path), 494, 21)
            and read(".rodata", 0x44be0e, len(PATTERN)) == PATTERN
            and slots[0x64df6b8] == 0x1680e80, "panic provenance")
    frames = {f["start"]: f for f in fde_extents(data)[1] if f["section"] == ".text"}
    caller = read(".text", CALLER, 5385)
    require(frames[CALLER]["end"] == CALLER + len(caller), "connector extent")
    dispatch = check_dispatch(caller)
    peers = {}
    for key, name, addr in (("23", "liner", 0x1500960), ("key", "daily-liner", 0x155c700)):
        folder = HERE.parent / ("RE-001-node115-foundation-" + name)
        rows = json.loads((folder / "records.json").read_bytes())["records"]
        row, = [r for r in rows if r["start"] == addr]
        peer, = row["bindings"]
        slot = peer.get("target", peer.get("destination"))
        require(slots[slot] == peer["resolved"], "unrelated slot")
        peers[key] = peer
    result, code = [], bytearray()
    for key, start in [("23", TARGETS[23]), ("key", 0x2e97940), ("map", 0x2e88c80),
                       ("341", TARGETS[341]), ("344", TARGETS[344]), ("241", TARGETS[241])]:
        row = src[key]
        body = bytes.fromhex(row["body"])
        fields = row["relocations"]
        require(frames[start]["end"] == start+len(body), "callback FDE")
        raw = read(".text", start, len(body))
        before = compare(body, raw, fields)
        require(before["relocation_qualified"], "callback instruction mismatch")
        if key in ("341", "344"):
            dest = 0x2e97940 if key == "341" else 0x2e88c80
            edges = [start + f["offset"] + 4 + struct.unpack_from("<i", raw, f["offset"])[0]
                     for f in fields if f["kind"] == 4]
            require(edges == [dest, dest], "debug delegation")
        placed = bind(row, start, peers[key]) if key in peers else body
        after = compare(placed, raw, [] if key in peers else fields)
        require(after["relocation_qualified"], "placement")
        result.append(dict(key=key, start=start, end=start+len(body), fde=frames[start]["fde"],
                           target_body_sha256=digest(raw), source_body_sha256=digest(placed),
                           source_offset=len(code) if key in peers else None,
                           before=before, after=after, binding=peers.get(key)))
        if key in peers:
            code.extend(placed)
    return code, dict(target_sha256=NODE, connector_sha256=digest(caller), dispatch=dispatch, records=result)


if __name__ == "__main__":
    write = sys.argv[1:2] == ["--write"]
    source = HERE / "compiler.json"
    if write:
        source.write_text(json.dumps(extract(Path(sys.argv[2])), indent=2, sort_keys=True)+"\n", encoding="utf-8")
    src = json.loads(source.read_bytes())
    if sys.argv[1:2] == ["--built"]:
        require(extract(Path(sys.argv[2])) == src, "compiler replay")
    code, report = replay(src)
    records = json.dumps(report, indent=2, sort_keys=True)+"\n"
    if write:
        (HERE / "comparison.json").write_text(records, encoding="utf-8")
        (HERE / "placed.bin").write_bytes(code)
    require((HERE / "placed.bin").read_bytes() == code and
            (HERE / "comparison.json").read_text(encoding="utf-8") == records, "packet drift")
    print("node #115 connector, 51 instruction checks, 6 callback/helper FDEs, 46 newly placed bytes")
