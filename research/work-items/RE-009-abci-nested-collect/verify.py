"""RE-009 #3923. Compare nested collector handoffs, preserving unequal extents."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from capstone.x86 import X86_OP_MEM, X86_OP_REG

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("queued", HERE.parent / "RE-009-abci-nested-job/verify.py")
job = importlib.util.module_from_spec(spec)
spec.loader.exec_module(job)
base, require, sha = job.base, job.require, job.sha
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GROUP = HERE.parent / "RE-009-node115-abci-group-identity/linked.json"
ROUTES = (
    ("entry", "check_first", 0x5618890, 0x564bc00, 0x5b5c380, 0x57c3bc0, 0x5b3c230, 0x5921e20),
    ("alternate", "check_second", 0x5618990, 0x564b740, 0x5b5c2d0, 0x57c3a60, 0x5b35f80, 0x5921480),
)
# Positions are in the 445-byte compiler body. The corresponding ELF fields
# all follow the differing block and sit one byte later.
GOT = dict(zip((294, 321, 338, 383, 441), base.GOT.values(), strict=True))
DATA = dict(zip((288, 303, 310, 365, 372), base.DATA.values(), strict=True))
DIRECT = {265: (0x5963a10, "do_reserve_and_handle"),
          396: (0x563ab60, "drop_in_place$LT$rayon..iter..collect..special_extend"),
          414: (0x5b6d0b0, "consumer..CollectResult"),
          427: (0x563ab60, "drop_in_place$LT$rayon..iter..collect..special_extend"),
          435: (0x63f0a50, "_Unwind_Resume")}


def handoff(t, block):
    """Trace whole qwords only. Names denote arbitrary input values, not samples."""
    capture = ("capacity", "rows_ptr", "rows_len", "actions_ptr", "actions_len", "context")
    memory = {("rbx", 8*i): v for i, v in enumerate(capture)}
    regs = {"rax": ("output",), "r15": ("request",)}
    flags = None
    for ins in t.disassemble(0, block):
        op = ins.mnemonic
        require(op in ("mov", "movaps", "movups", "lea", "cmp", "cmovae", "cmovb"), op)
        dst, src = ins.operands
        width = 16 if op in ("movaps", "movups") else 8
        require(dst.size == src.size == width and ins.addr_size == 8, "operand width")

        def cells(arg):
            m = arg.mem
            name = ins.reg_name(m.base)
            require(arg.type == X86_OP_MEM and name in ("rsp", "rbx")
                    and not m.segment and not m.index and m.disp % 8 == 0, ins.op_str)
            return [(name, m.disp + i) for i in range(0, width, 8)]

        if op == "lea":
            value = (cells(src)[0],)
        elif src.type == X86_OP_MEM:
            value = tuple(memory[key] for key in cells(src))
        else:
            require(src.type == X86_OP_REG, "source")
            value = regs[ins.reg_name(src.reg)]
        if dst.type == X86_OP_MEM:
            require(op in ("mov", "movaps", "movups"), "store instruction")
            for key, word in zip(cells(dst), value, strict=True):
                require(key[0] == "rsp" and key not in memory, "unexpected store")
                memory[key] = word
            continue
        require(dst.type == X86_OP_REG, "destination")
        name = ins.reg_name(dst.reg)
        require(name in ("rcx", "rdi", "rdx", "rsi", "r8", "xmm0", "xmm1", "xmm2"), name)
        if op == "cmp":
            flags = regs[name] + value
            require(flags == ("rows_len", "actions_len"), "compare order")
            continue
        if op in ("cmovb", "cmovae"):
            # The pair describes both unsigned cases: below, then above/equal.
            require(flags is not None, "missing length compare")
            choices = value + regs[name] if op == "cmovb" else regs[name] + value
            require(choices == flags, "wrong unsigned minimum")
            value = ("min_u64",)
        regs[name] = value

    require([regs[r] for r in ("rdi", "rsi", "rdx")] ==
            [(("rsp", n),) for n in (0x90, 0x70, 0x10)], "producer arguments")
    stack = {off: word for (base_reg, off), word in memory.items() if base_reg == "rsp"}
    expected = ("actions_ptr", "actions_len", ("rsp", 0x68), "output", "request", "min_u64",
                *capture, *capture[:3])
    require(stack == dict(zip(range(0x10, 0x88, 8), expected, strict=True)), "stack words")
    return stack


def pc(offset):
    """Only map instruction boundaries outside the differing setup sequence."""
    require(offset <= 0x4f or offset >= 0xb5, "edge into setup interior")
    return offset + (offset >= 0xb5)


def compare_text(t, src, dst, fields):
    require((len(src), len(dst)) == (445, 446), "collector extents")
    require(len(fields) == 16 and set(fields) == {*GOT, *DIRECT, *DATA, 200}, "field set")
    require(handoff(t, src[0x4f:0xc7]) == handoff(t, dst[0x4f:0xc8]), "driver handoff")
    # The three capacity branches cross the setup in the forward direction.
    # The reserve recheck crosses in reverse. Check every local jump.
    def jumps(code):
        ins = t.disassemble(0, code)
        starts = {i.address for i in ins}
        result = []
        for i in ins:
            if i.mnemonic.startswith("j"):
                to = i.operands[0].imm
                require(to in starts, "branch not at instruction boundary")
                result.append((i.address, i.mnemonic, to))
        return result

    edges = jumps(src)
    require(len(edges) == 9 and jumps(dst) == [(pc(a), op, pc(b)) for a, op, b in edges],
            "local jump mismatch")
    # Outside the 102/103-byte schedule, compare every byte except the 16
    # externally bound fields. Four branch displacements change by one.
    external = {p+i for p in fields for i in range(4)}
    diffs = [i for i, b in enumerate(src) if not 0x4f <= i < 0xb5
             and i not in external and b != dst[pc(i)]]
    require(diffs == [0x2d, 0x36, 0x3f, 0x119], "unexpected text difference")
    return edges


def check_frames(src, dst):
    require((src["range"], dst["range"]) == (445, 446) and src["cie"] == dst["cie"], "unwind")
    require(src["personality"] == "rust_eh_personality" and dst["personality"] == "0x5cad7b0",
            "personality")
    # DW_CFA_advance_loc1 after the rsp adjustment at +14.
    a, b = src["cfa"], dst["cfa"]
    require(a.count(b"\x02\xde") == 1 and a.replace(b"\x02\xde", b"\x02\xdf") == b
            and pc(14 + 0xde) == 14 + 0xdf, "CFA advance")
    sites = [(pc(p), pc(p+n)-pc(p), pc(lp), act) for p, n, lp, act in src["sites"]]
    require(len(sites) == 6 and sites == dst["sites"] and src["filters"] == dst["filters"]
            and src["types"] == dst["types"], "LSDA mapping")
    require(src["lsda"][:5] == dst["lsda"][:5] == bytes.fromhex("ff9b290122")
            and src["lsda"][39:] == dst["lsda"][39:], "LSDA header/actions")
    return sites


def destinations(t, start, code, driver):
    expected = {pos: pair[0] for pos, pair in {**DIRECT, **GOT}.items()}
    expected.update(DATA)
    expected[200] = driver
    edges = base.operands(t.disassemble(start, code), start, start+len(code))
    require({p: dest for p, (_, dest) in edges.items()} ==
            {pc(p): dest for p, dest in expected.items()}, "external destinations")
    return edges


def bindings(t, objects, functions, unit, start, driver):
    direct = {200: (driver, "13with_producer"), **DIRECT}
    native = destinations(t, start, t.body(start), driver)
    require(len(unit[3]) == len(native) == 16, "operand count")
    links = []
    for field in unit[3]:
        at, kind, addend, symbol = field[:4]
        pos = pc(at)
        ins, dest = native[pos]
        require(addend == -4 and unit[2][at:at+4] == bytes(4), "relocation input")
        require(struct.unpack_from("<i", t.body(start), pos)[0] == dest-start-pos-4, "displacement")
        row = {"offset": at, "kind": kind, "target": hex(dest)}
        if at in direct:
            va, name = direct[at]
            require(kind == 4 and dest == va and name in symbol and ins.mnemonic == "call", row)
            if at == 435:
                require(job.prior.imports(t)[dest] == symbol, "PLT")
            else:
                child = functions[symbol]
                qualified = job.prior.qualifies(child[2], t.body(dest), child[3])
                require(qualified == (at in (265, 396, 427)), "helper qualification")
                row.update(helper=[len(child[2]), len(t.body(dest)), qualified])
        elif at in GOT:
            slot, va, name = GOT[at]
            require(kind == 9 and slot == dest and t.relative[dest] == va and name in symbol, row)
            row.update(resolved=hex(va))
        else:
            require(kind == 2 and DATA[at] == dest and ins.mnemonic == "lea", row)
            row.update(base.parallel.bind_constant(t, objects, unit, field, dest))
            if "location" in row:
                row["location"] = base.parallel.crate_path(row["location"])
        links.append(row)
    require({pc(r["offset"]) for r in links} == set(native), "operand coverage")
    return links


def producer_reads(t, producer, worker):
    # These are offsets in each callee, independent of the collector's +1.
    def moves(code):
        return {i.address: i.op_str for i in t.disassemble(0, code) if i.mnemonic == "mov"}

    first, second = moves(producer), moves(worker)
    require(first[0xa] == "rcx, qword ptr [rsi + 0x10]" and
            first[0x26] == "qword ptr [rsi + 0x10], 0", "owned length")
    require(first[0x3a] == "rsi, rdx" and first[0x3d] == "rdx, rax", "callback argument")
    require(second[0x2a] == "r14, qword ptr [rsi + 0x28]", "callback limit")


def measure(t, image, build, route, prior):
    entry, callback, caller, start, driver, run, bridge, check = route
    objects, functions = build
    unit, = [functions[s] for s in base.closure(functions, entry)
             if s in functions and "collect_with_consumer" in s]
    require(base.closure(functions, unit[1]) & {"check_first", "check_second"} == {callback},
            "wrong callback")
    code, fields = unit[2:]
    native = t.body(start)
    require(prior["caller"] == caller and prior["target_sha256"] == sha(native)
            and prior["comparison"] == "unequal extent", "historical comparison")
    old = bytes.fromhex(prior["source_hex"])
    require(old[:0x4f] == code[:0x4f] and old[0xb5:] == code[0xb5:]
            and prior["relocations"] == job.prior.rows(fields), "compiler surroundings")
    offsets = [f[0] for f in fields]
    jumps = compare_text(t, code, native, offsets)
    require(compare_text(t, old, native, offsets) == jumps, "historical branches")
    require(not job.prior.qualifies(code, native, fields), "byte match is still false")
    calls = []
    for a, pos, target in ((caller, 0x85, start), (start, 0xc9, driver),
                           (driver, 0x41, run), (run, 0x9f, bridge), (bridge, 0x261, check)):
        inst, va = base.edges(t, a)[pos]
        require(inst.mnemonic == "call" and va == target, "wrong native route")
        calls.append([hex(inst.address), hex(va)])
    producer_reads(t, t.body(driver), t.body(run))
    src, dst = base.frame(unit), image.frame(start)
    sites = check_frames(src, dst)
    links = bindings(t, objects, functions, unit, start, driver)
    print(entry, hex(start), "445 != 446, 16 operands, 9 jumps, 6 landing regions", callback)
    print("route", calls)
    return code, dict(start=hex(start), fde=t.fdes[start], sha256=sha(native), calls=calls,
                      source_size=len(code), target_size=len(native), byte_match=False,
                      prior_sha256=sha(old), jumps=jumps, bindings=links, sites=sites,
                      source_cfa=src["cfa"].hex(), target_cfa=dst["cfa"].hex(),
                      source_lsda=src["lsda"].hex(), target_lsda=dst["lsda"].hex())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = job.Target()
    require(sha(t.data) == TARGET, "node digest")
    old = json.loads(GROUP.read_bytes())
    require(old["target_sha256"] == TARGET, "group digest")
    trials = {r["callee"]: r for r in old["trials"]}
    image = job.unwind.Image(t.data)
    print("RE-009 #3923", TARGET, flush=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    model = Path("src/node115-abci/src/actions/prepare.rs").read_text()
    source = "mod row {\n" + model + "\n}\n" + (job.HERE / "rows.rs").read_text()
    os.environ["CARGO_BUILD_JOBS"] = "4"
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp).resolve()
        if not args.deps:
            job.fold.runner.dependencies(root / "deps")
        deps = (args.deps or root / "deps/release/deps").resolve()

        def probe(name):
            build = job.compact.lists.build(root / name, deps, source, 8)
            return [measure(t, image, build, r, trials[r[3]]) for r in ROUTES]

        rows = probe("first")
        require(rows == probe("repeat") and rows[0][0] == rows[1][0], "repeat builds")
    result = dict(target_sha256=TARGET, source_sha256=sha(source.encode()),
                  compiler_hex=rows[0][0].hex(), comparisons=[r for _, r in rows])
    data = (json.dumps(result, indent=2) + "\n").encode()
    path = HERE / "comparison.json"
    if args.write:
        path.write_bytes(data)
    require(data == path.read_bytes(), "saved comparison")
    print("comparison.json", sha(data))


if __name__ == "__main__":
    main()
