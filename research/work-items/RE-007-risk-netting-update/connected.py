"""Compile writeback, transition, and notifications as one Rust call graph."""
from collections import Counter
import os
import struct
import subprocess

from elftools.elf.elffile import ELFFile

from cases import ref
from compare import A, P, elf, frame, instructions, need, uw
from linked import ALERT, COUNT, LEV, SIZE, STORE, source
from store_check import SITES

DEFAULT, DEQUE, WRAP = 0x420adb0, 0x4546900, 0x45729b0
TIER = P.parent / "RE-004-i3908-perp-and-spot-meta-wave2/assets_wave2.rs"


def generate(root):
    root.mkdir()
    src = source(root)
    lib = root / "l1/src/lib.rs"
    lines = lib.read_text().splitlines()
    anchor, = [line for line in lines if "black_box(update_leverage" in line]
    lib.write_text("\n".join(line for line in lines if line != anchor))

    # Limited model domain. Keep the other three bytes of the tier word.
    tier = TIER.read_text().replace("max_leverage: u32,", "max_leverage: std::num::NonZeroU8, pad19: [u8;3],")
    tier = tier.replace("t.max_leverage as u8", "t.max_leverage.get()")
    tier = tier.replace("Cross(u32)", "Cross(std::num::NonZeroU32)")
    tier = tier.replace("leverage: u32, raw_usd", "leverage: std::num::NonZeroU32, raw_usd")
    tier = tier.replace("    match mode {", "    let max_lev = std::num::NonZeroU32::new(max_lev).unwrap();\n    match mode {")
    (root / "assets.rs").write_text(tier)

    text = src.read_text().replace(str(TIER.resolve()), "assets.rs")
    text = text.replace(str((P / "update.rs").resolve()), str((P / "transition.rs").resolve()))
    text = text.replace("divisor(&self) -> u32", "divisor(&self) -> NonZeroU32")
    text = text[:text.index("#[inline(never)]\nfn transition")] + "use update::transition;\n" + text[text.index("#[repr(C)]\npub struct Book"):]
    text = text[:text.index("pub fn store(")] + (P / "apply.rs").read_text()
    src.write_text(text + '\n#[cfg(not(replay))]\ninclude!(env!("RISK_ALLOCATOR"));\n')
    return src


def compile_graph(folder, command, allocator):
    folder.mkdir()
    subprocess.run(command + ["--out-dir", folder], check=True, env=dict(os.environ, RISK_ALLOCATOR=str(allocator)))
    funcs = {}
    for obj in sorted(folder.glob("*.o")):
        for name, (code, rel) in elf.functions(obj.read_bytes()).items():
            funcs.setdefault(name, []).append((code, rel, obj))
    symbol, = [n for n in funcs if "5store17h" in n]
    names = {STORE: symbol}
    for parent, edges in [(STORE, [(j, r[1]) for j, r in enumerate(SITES[:7])]),
                          (COUNT, [(2, SIZE)]), (DEQUE, [(1, WRAP), (2, WRAP)])]:
        (_, fields, _), = funcs[names[parent]]
        for index, dest in edges:
            r = fields[index]
            name = r["symbol"].removeprefix(".text.")
            need(r["kind"] == 4 and names.setdefault(dest, name) == name, "direct edge")
    result = {}
    for va, name in names.items():
        (code, rel, obj), = funcs[name]
        result[va] = name, code, rel, frame(obj, name), obj
    return result


def exercise(src, command, deps):
    binary = src.parent / "fixture"
    with src.open("a") as f:
        f.write((P / "connected_fixture.rs").read_text())
    subprocess.run(command + [src] + deps + ["--cfg", "replay", "-o", binary], check=True)
    inputs = [*ref.named_cases(), *ref.grid_cases(), *ref.vector_cases(9000)]
    typed = [c for c in inputs if c.args[0] in (0, 1) and c.args[1] != 0]
    data = ""
    for c in typed:
        args = list(c.args)
        args[8] &= 0xffffffff  # Table id only. The high half is padding.
        data += " ".join(map(str, args)) + "\n"
    result = subprocess.run([binary], input=data, text=True, stdout=subprocess.PIPE, check=True)
    outcomes = Counter()
    for c, line in zip(typed, result.stdout.splitlines(), strict=True):
        status, balance, row, *_ = ref.spec_run(c)
        if status != "ok":
            balance, row = c.args[11], c.args[:9]
        expect = [balance, int(row[3] != 0), row[1], row[2] if row[0] == 1 else 0, *row[3:8], row[8] & 0xffffffff]
        label, *values = line.split()
        need(label == status and list(map(int, values)) == expect, c.name)
        outcomes[label] += 1
    print("fresh / retry at 0, 63, 64, 65 passed, total MAX-11 / MAX-6")
    print("typed writeback", len(typed), dict(outcomes), "excluded", len(inputs)-len(typed))
    print("stream hashes", elf.sha(data.encode()), elf.sha(result.stdout.encode()))


def compare_transition(t, func, shared):
    from compare import source_role
    from size import location

    _, code, fields, _, obj = func
    lines = {11: ref.LOC_A, 19: ref.LOC_S, 27: ref.LOC_SIZE, 35: ref.LOC_SIZE,
             43: ref.LOC_SUB, 51: ref.LOC_SUB, 101: ref.LOC_NEG, 136: ref.LOC_QUOT}
    raw = t.read(A, t.fde_extent(A))
    target = Counter(i.address+i.size+i.disp for i in instructions(raw, A) if "rip" in i.op_str)
    mask = bytes.fromhex("ffffffffffffff7f") * 2
    roles = Counter()
    with obj.open("rb") as stream:
        e = ELFFile(stream)
        for r in fields:
            sym = r["symbol"]
            if "quantity_alert" in sym:
                need(shared[sym] == ALERT and r["kind"] == 9, "different report")
                role = ALERT
            elif sym.startswith(".LCPI"):
                s, = e.get_section_by_name(".symtab").get_symbol_by_name(sym)
                data = e.get_section(s["st_shndx"]).data()[s["st_value"]:]
                if data.startswith(mask):
                    role = "abs-mask"
                    print("source constant", r["offset"], mask.hex())
                else:
                    role = source_role(e, t, sym)
            elif sym.startswith(".data.rel.ro") and e.get_section_by_name(sym)["sh_size"] == 24:
                path, line, col = location(obj, sym)
                need(path == str((P/"transition.rs").resolve()).encode(), "transition Location")
                role = lines[line]
            else:
                role = source_role(e, t, sym)
            roles[role] += 1
            print("transition field", r["offset"], r["kind"], hex(role) if isinstance(role, int) else role)
    need(roles-target == {"abs-mask": 1} and target-roles == {0x459360: 1}, "operand delta")
    need(roles[ALERT] == 22 and roles[ref.SLOT_PANIC] == 2, "call counts")
    print("one extra abs mask, one missing 0x459360, reports", roles[ALERT], "panics", roles[ref.SLOT_PANIC])


def place(code, fields, va, sites, shared):
    placed = bytearray(code)
    for r, dest in zip(fields, sites, strict=True):
        off, sym = r["offset"], r["symbol"]
        need(shared.setdefault(sym, dest) == dest, "inconsistent symbol")
        need(r["kind"] in (2, 4, 9) and r["width"] == 4 and r["addend"] == -4
             and code[off:off+4] == bytes(4), "bad operand")
        struct.pack_into("<i", placed, off, dest-va-off-4)
    return placed


def check_graph(t, graph, destinations):
    node = uw.load_target()
    sites = {va: destinations[va] for va in (DEFAULT, DEQUE, WRAP, COUNT)}
    for va in (SIZE, LEV):
        sites[va] = [0x4717860, 0x47172c0, 0x3ed2d10, 0x648ba68, ALERT,
                     0x648ba68 if va == SIZE else 0x648bd40, ALERT,
                     0x648bb70, ALERT, 0x648bb70, ALERT, 0x6493b48, 0x64df620]
    shared = {}
    for va, (name, code, fields, f, _) in graph.items():
        raw = t.read(va, t.fde_extent(va))
        g = node.frame(va)
        need(len(code) == f["range"] and len(raw) == g["range"], "extent")
        diff = [k for k in f if k != "start" and f[k] != g[k]]
        print(hex(va), "source", len(code), elf.sha(code), "target", len(raw), elf.sha(raw),
              "fields", len(fields), "frame differences", sorted(diff))
        if va not in sites and va not in (STORE, A):
            need(len(code) != len(raw), "entry control")
            continue
        print("object", code.hex())
        print("CFA", f["cfa"].hex(), g["cfa"].hex())
        if va not in sites:
            ins = instructions(code, 0)
            need((len(code), len(fields), len(ins)) == ((985, 14, 211) if va == STORE else (3480, 58, 831)),
                 "integrated mismatch")
            continue
        bound = sites[va]
        need(not diff and place(code, fields, va, bound, shared) == raw, "joint placement")
        metrics = elf.bp.compare(code, raw, elf.strip(fields))
        need(metrics["relocation_qualified"], "helper comparison")
        for r, dest in zip(fields, bound, strict=True):
            print(hex(va), r["offset"], r["kind"], hex(dest))
        for j in range(len(code)):
            bad = bytearray(code)
            bad[j] ^= 1
            try:
                equal = place(bad, fields, va, bound, shared) == raw
            except ValueError:
                continue
            need(not equal, "corrupt helper")
        need(all(t.read(va+d, len(raw)) != raw for d in (-1, 1)), "shift")
        print("raw equal", metrics["raw_equal_bytes"], "placed and byte mutations rejected", len(code))
    _, body, fields, _, _ = graph[STORE]
    ins = {i.address: i for i in instructions(body, 0)}
    for index, (r, (pc, dest, role, kind)) in enumerate(zip(fields, SITES, strict=True)):
        role = {4: "transition", 6: "update_leverage"}.get(index, role)
        off = r["offset"]
        need(role in r["symbol"] and r["kind"] == (4 if index < 7 else kind)
             and r["width"] == 4 and r["addend"] == -4 and body[off:off+4] == bytes(4), "store field")
        if index < 7:
            need(ins[off-1].mnemonic == "call" and graph[dest][0] == r["symbol"].removeprefix(".text."), "call")
        print("store field", off, r["kind"], role, hex(pc), hex(dest))
    for off, op, arg in [(0x35, "cmp", "dword ptr [rsp + 0x70], 1"), (0x44, "jne", "0x6d"),
                         (0x2c2, "cmp", "dword ptr [rsp + 0x10], 2"), (0x2c7, "je", "0x3cc"),
                         (0x315, "movups", "xmmword ptr [r13], xmm0"), (0x31a, "mov", "qword ptr [r15], rax"),
                         (0x361, "cmp", "r14d, r15d"), (0x364, "je", "0x376")]:
        need((ins[off].mnemonic, ins[off].op_str) == (op, arg), "writeback")
    compare_transition(t, graph[A], shared)


def compare_connected(t, root, deps, rust, destinations):
    folder = root / "connected"
    src = generate(folder)
    flags = ["--crate-type=lib", "-Ccodegen-units=2", "--emit=obj"]
    print("connected twice", *rust[:-1], "<tmp>/connected/store.rs <locked dependencies>", *flags)
    cmd = rust[:-1] + [src] + deps + flags
    allocator = (root / "first/allocator.rs").resolve()
    first, second = [compile_graph(folder / name, cmd, allocator) for name in ("one", "two")]
    need(first.keys() == second.keys() and all(first[k][:-1] == second[k][:-1] for k in first), "graph rebuild")
    check_graph(t, first, destinations)
    print("fixture", *rust[:-1], "<tmp>/connected/store.rs <locked dependencies> --cfg replay -o <tmp>/fixture")
    exercise(src, rust[:-1], deps)
