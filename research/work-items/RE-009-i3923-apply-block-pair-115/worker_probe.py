"""Compile the catch-up worker and its caller together. Only inspect ELF data."""
import io
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORKER = HERE.parent / "RE-009-node115-abci-applied-height"
START = 0x22ED900
CALLER = 0x2D23610


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def source():
    """Use the prior worker's opaque error type and the actual End layout of apply.rs."""
    caller = (HERE / "apply.rs").read_text(encoding="utf-8").replace('include!("alloc.rs");', '')
    caller = caller.replace("    timing_pad: [u8; 0x12a0 - 0xb70 - 0x70],", """
    lead: [u8; 16],
    epoch: Option<u64>,
    before_history: [u8; 0x590 - 0x90],
    history: staged::History,
    timing_pad: [u8; 0x12a0 - 0xb70 - 0x5b0],""")
    caller = caller.replace("    trailing: [u8; 0x10e8 - 0xb9b],", """
    stake_pad: [u8; 0xd88 - 0xb9b],
    staking: [u64; 1],
    trailing: [u8; 0x10e8 - 0xd90],""")
    caller = caller.replace("    fn end_catchup(state: *mut (), replay: bool) -> End;", "")
    caller = caller.replace("                end_catchup\n", "                staged::step\n")
    signature = "fn block<const CATCH: bool>(&mut self, input: Input) -> Output<Receipt> {"
    require(caller.count(signature) == 1, "block source")
    caller = caller.replace(signature, signature + "\n        const { assert!(!CATCH || N == 0) };")
    types = (HERE.parent / "RE-009-node115-abci-executed-rows/probe/types.rs").read_text(encoding="utf-8").split("pub type Slot")[0]
    allocator, fields = types.split("#[repr(u16)]")
    worker = (WORKER / "worker.rs").read_text(encoding="utf-8").replace("enum History {", "pub enum History {")
    worker = (worker[:worker.index("#[repr(C)]\nstruct State")] +
              "type State = super::State<0>;\ntype Round = super::End;\n" +
              worker[worker.index('unsafe extern "Rust" {\n    safe fn stage'):])
    worker = worker.replace('''#[unsafe(no_mangle)]
fn step(owner: &mut &mut State, flag: bool) -> Round {
    let owner = &mut **owner;''', '''#[inline(never)]
pub unsafe fn step(input: *mut (), flag: bool) -> Round {
    // The only caller passes the address of its compact Box<State<0>>.
    let owner = unsafe { &mut **input.cast::<Box<State>>() };''').replace("owner.mode", "owner.feature")
    worker = worker[:worker.index("struct Round([u64; 9]);")] + worker[worker.index("#[inline(never)]\nfn produce"):]
    limited = Path("src/node115-base/src/limited_display.rs").read_text(encoding="utf-8")
    return (caller + "\n" + allocator + "\nmod staged {\n#[repr(u16)]" + fields + worker +
            "mod limited {\n" + limited + "\n}\n}\n" +
            "const _: () = { assert!(offset_of!(State<0>,epoch)==0x80 && offset_of!(State<0>,staking)==0xd88); };\n")


def objects(prior, deps):
    lib, = deps.glob("libchrono-*.rlib")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        (folder / "probe.rs").write_text(source(), encoding="utf-8")
        subprocess.run([*prior["FLAGS"], "-Ldependency=" + str(deps), "--extern", "chrono=" + str(lib),
                        "probe.rs"], cwd=folder, check=True)
        result = {}
        for path in folder.glob("probe.probe*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            syms = obj.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                if sym.name != "catchup" and "6staged4step17h" not in sym.name:
                    continue
                section = obj.get_section(sym["st_shndx"])
                body = section.data()
                require(sym["st_value"] == 0 and sym["st_size"] == len(body), "section bounds")
                rel = obj.get_section_by_name(".rela" + section.name)
                require(rel["sh_info"] == sym["st_shndx"], "relocation section")
                fields = []
                for r in rel.iter_relocations():
                    ref = syms.get_symbol(r["r_info_sym"])
                    label = ref.name or obj.get_section(ref["st_shndx"]).name
                    fields.append([r["r_offset"], r["r_info_type"], label, r["r_addend"]])
                key = "caller" if sym.name == "catchup" else "worker"
                require(key not in result, "ambiguous worker")
                result[key] = sym.name, body, sorted(fields)
        return result


def build(prior):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        subprocess.run([*prior["CARGO"], "--target-dir", tmp], check=True,
                       env=dict(os.environ, CARGO_PROFILE_RELEASE_LTO="thin",
                                CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true"))
        deps = Path(tmp).resolve() / "release/deps"
        return objects(prior, deps)


def decode(body):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    code = {i.address: i for i in cs.disasm(body, 0)}
    require(sum(i.size for i in code.values()) == len(body), "instruction extent")
    return code


def transfer(code, pc, slot, register, dest):
    """Track the nine qwords in a straight-line return copy."""
    regs, stores = {}, {}
    for _ in range(10):
        i = code[pc]
        require(i.mnemonic in ("movups", "mov"), "return instruction")
        dst, src = i.operands
        require(dst.size == src.size and dst.size in (8, 16), "return width")
        if dst.type == capstone.x86.X86_OP_REG:
            require(src.type == capstone.x86.X86_OP_MEM and not src.mem.index
                    and i.reg_name(src.mem.base) == "rsp", "return load")
            regs[dst.reg] = (src.mem.disp - slot, src.size)
        else:
            require(dst.type == capstone.x86.X86_OP_MEM and not dst.mem.index
                    and i.reg_name(dst.mem.base) == register and src.type == capstone.x86.X86_OP_REG,
                    "return store")
            offset = dst.mem.disp - dest
            require(regs.get(src.reg) == (offset, dst.size) and offset not in stores, "return origin")
            stores[offset] = dst.size
        pc += i.size
    require(stores == {0: 16, 16: 16, 32: 16, 48: 16, 64: 8}, "return coverage")


def inspect(caller, worker, native):
    outer, inner = decode(caller), decode(worker)
    call, mode, engine, owner = ((0xced, 0xcd3, "r13", 0x1f0) if native else
                                 (0xce4, 0xcca, "r12", 0x148))
    pc = mode
    for op, operands in [("xor", "edx, edx"), ("cmp", f"dword ptr [{engine}], 2"), ("sete", "dl"),
                         ("lea", "rdi, [rsp + 0x1a0]"), ("mov", f"rsi, qword ptr [rsp + {owner:#x}]")]:
        i = outer[pc]
        require((i.mnemonic, i.op_str) == (op, operands), "worker arguments")
        pc += i.size
    require(pc == call and outer[pc].bytes[0] == 0xe8, "worker call")
    displacement = int.from_bytes(outer[pc].bytes[1:], "little", signed=True)
    require(displacement == (START - CALLER - call - 5 if native else 0), "worker destination")
    slot, output = (0x68, "r12") if native else (0x60, "r13")
    require(inner[0x15].mnemonic == "mov" and inner[0x15].op_str == output + ", rdi", "output argument")
    require(inner[0x503].mnemonic == "lea" and inner[0x503].op_str == f"rdi, [rsp + {slot:#x}]", "producer slot")
    produce = 0x50b if native else 0x510
    require(inner[produce].bytes[0] == 0xe8 and inner[produce+5].op_str == "rax, qword ptr [r14 + 0x28]",
            "height after producer")
    release = 0x66e if native else 0x677
    pc = release
    for op, operands in [("mov", "rsi, qword ptr [rsp + 0xb0]"), ("test", "rsi, rsi"),
                         ("jle", hex(release + 29)), ("mov", "rdi, qword ptr [rsp + 0xb8]"),
                         ("xor", "edx, edx")]:
        i = inner[pc]
        require((i.mnemonic, i.op_str) == (op, operands), "capacity guard")
        pc += i.size
    require(inner[pc].bytes[:2] == b"\xff\x15" and pc+inner[pc].size == release+29, "release call")
    transfer(inner, 0x695 if native else 0x69e, slot, output, 0)
    transfer(outer, 0x1938 if native else 0x1762, 0x1a0, "rax", 0x30)
    return dict(call=call, produce=produce, slot=slot, release=pc,
                size=len(worker), instructions=len(inner), caller_size=len(caller))


def compare(verify, target, prior, functions):
    _, caller, fields = functions["caller"]
    symbol, worker, refs = functions["worker"]
    require([r for r in fields if r[2].removeprefix(".text.") == symbol] == [[0xce5, 4, symbol, -4]],
            "joint call relocation")
    require(target.fdes[START]["end"] == START+2125 and target.fdes[CALLER]["end"] == CALLER+8204,
            "node extents")
    node = target.body(START, 2125)
    native = inspect(target.body(CALLER, 8204), node, True)
    model = inspect(caller, worker, False)
    require(len(worker) == len(node), "joint worker extent")
    # The old probe called the opaque Round destructor. The joint probe drops
    # the concrete End type defined by apply.rs. Keep its role at the same VA.
    ins = decode(node)
    by_field = {i.address+i.size-4: i for i in decode(worker).values()}
    require(len(refs) == len(prior["EDGES"]) == 42, "worker field count")
    bindings = []
    for (role, pc, dest), (pos, kind, name, add) in zip(prior["EDGES"], refs, strict=True):
        x, y = ins[pc], by_field[pos]
        needle = "drop_in_place$LT$probe..End$" if role == "Round" else role
        expected = 4 if x.bytes[0] == 0xe8 else (9 if dest in prior["SLOTS"] and dest < 0x64f0000 else 2)
        require(needle in name and x.mnemonic == y.mnemonic and kind == expected, "worker operand")
        require(START + pc + x.size + int.from_bytes(x.bytes[-4:], "little", signed=True) == dest,
                "node operand")
        origin = {"LABEL": 0x64f0190, "ARGS": 0x64f01c0}.get(role, dest)
        require(add == dest-origin-4 and y.bytes[-4:] == bytes(4), "worker relocation")
        bindings.append([pc, dest, y.address, pos, kind, add])
    require(any(r[2] == model["produce"] and r[1] == 0x2c71eb0 for r in bindings)
            and any(r[2] == model["release"] and r[1] == 0x64df4a0 for r in bindings),
            "worker roles")
    return dict(native=native, model=model, worker_sha256=verify.digest(worker),
                caller_sha256=verify.digest(caller), target_sha256=verify.digest(node),
                equal_positions=sum(x == y for x, y in zip(node, worker, strict=True)),
                bindings=bindings)


def rebuild(verify, target):
    prior = runpy.run_path(str(WORKER / "verify.py"))
    functions = build(prior)
    result = compare(verify, target, prior, functions)
    for key, offset, reason in (("caller", 0xce5, "worker destination"),
                                ("worker", 0x682, "capacity guard"),
                                ("worker", 0x6a2, "return origin"),
                                ("caller", 0x1796, "return origin")):
        name, body, fields = functions[key]
        changed = bytearray(body)
        changed[offset] ^= 1
        try:
            compare(verify, target, prior, {**functions, key: (name, bytes(changed), fields)})
        except ValueError as exc:
            require(str(exc) == reason, "unexpected worker control: " + str(exc))
        else:
            raise ValueError("corrupt worker accepted")
    return result
