"""RE-009 #3923. Compare store decision graphs in #115 and fresh ET_REL objects."""
from collections import Counter
from pathlib import Path
import io
import json
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path("research/work-items/RE-009-i3923-abci-lthash-erase").resolve()))
from check_lt import FLAGS, PROBE, relocs, Target, require, operands, sha
from verify import SHA

# Caller, call site, store, serializer, state lookup, optional record operation.
CASES = {
    "account": (0x3c28d80, 0x3c29062, 0x3d49a60, 0x38c3e70, 0x3704e80, 0x452a200),
    "code": (0x3c28a90, 0x3c28d10, 0x3d48af0, 0x3916360, 0x3704880, 0x452a3e0),
    "slot": (0x3c287d0, 0x3c28a6b, 0x3d49270, 0x43c43a0, 0x3704210, 0x452a5c0),
}
WRITE, DROP, PUT = 0x3d5eba0, 0x64e6f80, 0x64e7398
MODES = set(range(256))
TAGS = {None, 0, 1, 2}


def asm(i):
    return (i.mnemonic + " " + i.op_str).strip()


def seq(ins, at, *terms):
    for i, term in enumerate(terms, at):
        require(asm(ins[i]) == term, f"{ins[i].address:#x}: {asm(ins[i])} expected {term}")
    return at + len(terms)


def mask(ins, k):
    require(ins[k].mnemonic == "mov" and ins[k].op_str.startswith("ecx, "), "bit set")
    seq(ins, k+1, "bt ecx, eax")
    bits = ins[k].operands[1].imm
    return {m for m in MODES if bits & (1 << (m % 32))}


def policy(ins, calls, name, native):
    """Recognize the two observed CFGs. Intersect branch predicates on finite domains."""
    slot = name == "slot"
    owner = "r12" if native and slot else "r14"
    ptr = "r14" if native and slot else "rdx"
    batch = "rbp" if slot and not native else "r13"
    index = {i.address: k for k, i in enumerate(ins)}

    def branch(k, mnemonic):
        require(ins[k].mnemonic == mnemonic, asm(ins[k]))
        return index[ins[k].operands[0].imm]

    def call(k, dest):
        require(ins[k].mnemonic == "call" and calls[ins[k].address] == dest, asm(ins[k]))

    def operand(k, prefix):
        require(asm(ins[k]).startswith(prefix), asm(ins[k]))
        return asm(ins[k])[len(prefix):]

    first, post = [k for k, i in enumerate(ins) if i.mnemonic == "movzx" and
                   i.op_str.endswith(" + 0x40]")]
    ser = CASES[name][3] if native else ("acct" if name == "account" else name) + "_ser"
    # First decision. Verify both argument structures, including the actual RDX base.
    if native:
        seq(ins, first, f"movzx eax, byte ptr [{'rax' if slot else owner} + 0x40]", "cmp eax, 0x17")
        j = first + (3 if slot else 4)
        require(all(i.mnemonic == "mov" and i.op_str.startswith("qword ptr [rsp")
                    for i in ins[first+2:j]), "spills")
        select = branch(j, "jae")
        plain = j+1
        require(branch(select+2, "jae") == plain, "plain edge")
        named = select+3
        fields = mask(ins, select) & set(range(23, 256))
    else:
        seq(ins, first, "movzx eax, byte ptr [r14 + 0x40]", "and eax, 0x1f", "cmp eax, 0x1c")
        plain = branch(first+3, "ja")
        require(branch(first+6, "jae") == plain, "plain edge")
        named = first+7
        fields = {m for m in mask(ins, first+4) if m % 32 <= 28}
    for block, word in [(plain, 1024), (named, 0x1000400)]:
        k = next(n for n in range(block, block+14) if ins[n].mnemonic == "call")
        call(k, ser)
        require(all(i.mnemonic in ("mov", "lea") for i in ins[block:k]), "serializer block")
        arg, = [i.operands[1].mem.disp for i in ins[block:k] if i.mnemonic == "lea"
                and i.op_str.startswith("rdx, [rsp")]
        require(any(asm(i) == f"mov dword ptr [rsp + {arg+8:#x}], {word:#x}"
                    for i in ins[block:k]), "serializer flag")
        require(any(asm(i) == f"mov byte ptr [rsp + {arg+12:#x}], 0"
                    for i in ins[block:k]), "bytes config")

    # Saved delta. The target's prefix-length guards split off allocation failure.
    k, = [n for n, i in enumerate(ins) if i.mnemonic == "setne"]
    reg = ("r14" if native else "rbx") if slot else "r15"
    seq(ins, k-4, f"test {reg}, {reg}")
    null = branch(k-3, "je")
    seq(ins, k-2, "xor eax, eax", f"cmp dword ptr [{reg}], 2", "setne al")
    if native:
        seq(ins, null, "mov eax, 1")
        save = branch(k + (4 if slot else 3), "jns") + int(slot)
        require(ins[save-1-int(slot)].mnemonic == "js", "null length")
        require(all(i.mnemonic in ("mov", "lea", "test", "js") and
                    not i.op_str.startswith(("rax,", "eax,")) for i in ins[null+1:save]), "null delta")
    else:
        seq(ins, k-5, "mov eax, 1")
        require(null == k+1, "null delta")
        save = k+1
    inc = asm(ins[save]).removeprefix("mov ").removesuffix(", rax")
    require(inc.startswith("qword ptr [rsp"), "increment slot")
    seq(ins, save, f"mov {inc}, rax")
    require(not any(asm(i).startswith(f"mov {inc},") for i in ins[save+1:post]), "overwritten")
    put, = [index[a] for a, d in calls.items() if d == (PUT if native else "rocksdb_writebatch_put")]
    require(save < first < put < post, "effect order")

    # Post-put decision. Validate branch joins as well as every leaf.
    seq(ins, post, f"movzx eax, byte ptr [{owner} + 0x40]")
    if native:
        x = post + (1 if slot else 2)
    else:
        seq(ins, post+1, "and eax, 0x1f", "cmp eax, 0x1c")
        x = post + (5 if slot else 6)
        if not slot:
            seq(ins, post+4, "mov r13, qword ptr [rsp + 8]")
    if not (native and slot):
        saved = operand(post+(1 if native else 3), "mov rdx, ")
        require(saved.startswith("qword ptr [rsp"), "state reload")
        stores = [asm(i) for i in ins[save:post] if asm(i).startswith(f"mov {saved},")]
        require(stores == [f"mov {saved}, {reg}"], str(stores))
    else:
        seq(ins, save+1, "mov qword ptr [rsp + 0xd0], r14")
        require([i.address for i in ins[save+2:post] if asm(i) == "mov r14, qword ptr [rsp + 0xd0]"]
                == [0x3d4958f, 0x3d49757], "slot reloads on ordinary and error paths")
    y = branch(x+2, "jae")
    z = branch(y+2, "jae")
    if not native:
        require(branch(x-1, "ja") == z, "upper guard")
    count = mask(ins, x) & (MODES if native else {m for m in MODES if m % 32 <= 28})
    defer = mask(ins, y) - count
    fixed = MODES - count - defer
    write = branch(x+4, "je")
    seq(ins, write, f"mov rax, qword ptr [{owner} + 0x38]", "mov rsi, qword ptr [rax + 0x40]")
    operand(write+2, "lea rdi, [rsp")
    seq(ins, write+3, f"mov rdx, {batch}")
    call(write+4, WRITE if native else "ext_write")
    # The absent value jumps here even before any key work.
    empty = next(i for i in range(12, 21) if ins[i].mnemonic == "je")
    require(branch(empty, "je") == write, "empty batch bypass")
    loaded = ins[empty-3 if native and slot else empty-2]
    require(loaded.mnemonic == "mov" and loaded.operands[1].mem.disp ==
            {"account": 24, "code": 32, "slot": 56}[name], "value offset")
    r = loaded.reg_name(loaded.operands[0].reg)
    seq(ins, empty-1, f"test {r}, {r}")

    for n in (x+3, y+3, z):
        seq(ins, n, f"test {ptr}, {ptr}")
        require(branch(n+1, "je") == write, "absent state")
        seq(ins, n+2, f"mov rax, qword ptr [{ptr}]")
    seq(ins, z+3, "cmp rax, 2")
    add = branch(z+4, "je")
    seq(ins, z+5, "cmp eax, 1")
    require(branch(z+6, "je") == write, "fixed no-op")
    seq(ins, x+6, "test rax, rax")
    if native:
        init = branch(x+7, "je")
        seq(ins, x+8, "cmp eax, 1")
        require(branch(x+9, "je") == write and branch(x+10, "jmp") == add, "count branches")
        seq(ins, y+6, "cmp rax, 2")
        require(branch(y+7, "je") == add, "defer add")
        seq(ins, y+8, "cmp eax, 1")
        require(branch(y+9, "je") == write, "defer no-op")
        destroy = y+10
        seq(ins, init, "mov eax, 2", f"mov qword ptr [{ptr}], rax")
        seq(ins, z+7, "mov eax, 1")
        require(branch(z+8, "jmp") == init+1, "fixed init")
        value = init+2
    else:
        seq(ins, y+6, "test rax, rax")
        destroy = branch(y+7, "je")
        require(branch(x+7, "jne") == y+8, "nonzero join")
        seq(ins, y+8, "cmp eax, 1")
        require(branch(y+9, "je") == write and y+10 == add, "shared add")
        seq(ins, x+8, "mov qword ptr [rdx], 2")
        seq(ins, z+7, "mov qword ptr [rdx], 1")
        value = x+9
        require(branch(z+8, "jmp") == value, "fixed init")
    seq(ins, destroy, f"mov rdi, {batch}")
    call(destroy+1, DROP if native else "rocksdb_writebatch_destroy")
    seq(ins, value, f"mov rax, {inc}")
    require(branch(value+1, "jmp") == add+5, "payload join")
    require(seq(ins, add, f"mov rcx, {inc}", f"add rcx, qword ptr [{ptr} + 8]",
                "mov rax, 0xffffffffffffffff", "cmovae rax, rcx", "cmovae rax, rcx",
                f"mov qword ptr [{ptr} + 8], rax") == write, "add join")
    groups = [(count, "set2"), (defer, "destroy"), (fixed, "set1")]
    effects = {(m, tag): (m in fields, int(tag != 2),
                          action if tag == 0 else "add" if tag == 2 else "write")
               for group, action in groups for m in group for tag in TAGS}
    return effects, [hex(ins[n].address) for n in (save, first, plain, named, put, post, destroy+1, add, write+4)]


def build():
    with tempfile.TemporaryDirectory(dir="work") as folder:
        p = Path(folder)
        require(sha(PROBE.read_bytes()) == "1f89570c96e810ab096f600c49af190b0b4c952a4493f1c488efc58a0d656d38",
                "allocator")
        (p/"allocator.rs").write_text(PROBE.read_text(encoding="utf-8").split("use std::io::")[0], encoding="utf-8")
        (p/"probe.rs").write_bytes((HERE/"probe.rs").read_bytes())
        subprocess.run(FLAGS, cwd=p, check=True)
        return (p/"probe.o").read_bytes()


def batch_links(t):
    # Only resolve dependencies of the three stores. No implementation credit here.
    def at(start):
        return {i.address: i for i in t.disassemble(start, t.body(start))}

    create, put, destroy = [t.relative[a] for a in (0x64e7390, PUT, DROP)]
    require((create, put, destroy) == (0x5d34a00, 0x5d34a50, 0x5d3a910), "batch slots")
    factory = at(create)
    ctor = factory[0x5d34a23].operands[0].imm
    require(asm(factory[0x5d34a05]) == "mov edi, 0x60" and ctor == 0x5fb9f90, "factory")
    init = at(ctor)
    lea = init[0x5fb9f94]
    require(asm(lea).startswith("lea rax, [rip + ") and asm(init[0x5fb9fa1]) == "add rax, 0x10"
            and asm(init[0x5fb9fa9]) == "mov qword ptr [rdi], rax", "vptr")
    vptr = lea.address + lea.size + lea.disp + 16
    indirect = at(put)
    require(asm(indirect[0x5d34a68]) == "mov rax, qword ptr [rdi]" and
            asm(indirect[0x5d34a93]) == "call qword ptr [rax + 0x10]", "dispatch")
    dst = t.relative[vptr+16]
    require(dst == 0x5fbf5d0 and len(t.body(dst)) == 453 and
            asm(at(destroy)[0x5d3a91d]) == f"call {t.relative[vptr]:#x}" and
            asm(at(destroy)[0x5d3a925]) == "mov esi, 0x60", "batch layout")
    print("batch vptr", hex(vptr), "put", hex(dst), "drop", hex(t.relative[vptr]))
    return {hex(a): [hex(t.fdes[a]["end"]), sha(t.body(a))]
            for a in (create, ctor, put, destroy, dst, t.relative[vptr])}


def register(rows):
    from vaults_registry_i3925 import load, upsert_windows

    packet = HERE.relative_to(Path.cwd())
    files = ("records.json", "stores.bin")
    pins = {str(packet/f): sha((HERE/f).read_bytes()) for f in files}
    windows = []
    existing = load()["windows"]
    for name, row in rows.items():
        start, end = row["fde"]["start"], row["fde"]["end"]
        caller, = [w for w in existing if w["target"] == "node115" and w["start"] == row["caller"]]
        require(caller["component"] == "abci", "review owner")
        w = dict(id=f"node115-fp-abci-lthash-store-{start:x}", target="node115", component="abci",
                 label=f"ABCI LtHash {name} store ({start:#x})", start=start, end=end,
                 target_body_sha256=row["target_sha256"], comparison_mode="extent-mismatch",
                 boundary_basis="Complete #115 .eh_frame FDE vs whole ELF STT_FUNC, unequal lengths",
                 source_kind="Independent rustc 1.95.0 store probe with external DB and codec contracts",
                 evidence=str(packet/files[0]),
                 source=dict(path=str(packet/files[1]), encoding="binary", offset=row["source_offset"],
                             length=row["source_length"], body_sha256=row["source_sha256"]))
        overlaps = [v for v in existing if v["target"] == "node115" and v["start"] < end and v["end"] > start]
        require(not overlaps or overlaps == [w], "review overlap")
        windows.append(w)
    upsert_windows(windows, shard="research/byte-windows/fp-abci.json", evidence=pins)


def analyze(t, obj):
    elf = ELFFile(io.BytesIO(obj))
    require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object")
    records = {}
    bodies = b""
    reference = None
    for name, (caller, site, start, ser, lookup, record) in CASES.items():
        body = t.body(start)
        end = start+len(body)
        upstream = t.disassemble(caller, t.body(caller))
        require(any(i.address == site and asm(i) == f"call {start:#x}" for i in upstream), "xref")
        ins = t.disassemble(start, body)
        refs = {i.address: d for i, d in operands(ins, start, end).values()}
        for d, n in [(ser, 2), (lookup, 1), (record, 1), (0x3d9e820, 2), (0x64e7390, 1),
                     (PUT, 1), (WRITE, 1), (DROP, 3), (0x3d57fc0, 1), (0x3d54580, 2 if name == "slot" else 1)]:
            require(sum(i.mnemonic == "call" and refs.get(i.address) == d for i in ins) == n, hex(d))
        a, native = policy(ins, refs, name, True)
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
        sec = elf.get_section(sym["st_shndx"])
        src = sec.data()
        require(sec.name == ".text."+name and sym["st_value"] == 0 and sym["st_info"]["type"] == "STT_FUNC"
                and len(src) == sym["st_size"] and len(src) != len(body), "review extent")
        compiled = t.disassemble(0, src)
        rel = list(relocs(elf, sec.name))
        edges = {}
        for off, kind, addend, label in rel:
            require(addend == -4 and src[off:off+4] == bytes(4) and kind in (2, 4, 9), "RELA")
            i, = [i for i in compiled if i.address+i.size-4 == off]
            edges[i.address] = label
        b, local = policy(compiled, edges, name, False)
        require(a == b and len(a) == 1024 and reference in (None, a), "decision mismatch")
        reference = a
        # Flip selector membership and the destination of the write call independently.
        for instructions, targets, is_node, data, base in [(ins, refs, True, body, start),
                                                           (compiled, edges, False, src, 0)]:
            for bits in (0x1c800000, 0x1fffe5, 0x1fe00000):
                i, = [i for i in instructions if asm(i) == f"mov ecx, {bits:#x}"]
                bad = bytearray(data)
                byte, bit = divmod(bits.bit_length()-1, 8)
                bad[i.address-base+i.imm_offset+byte] ^= 1 << bit
                other, _ = policy(t.disassemble(base, bytes(bad)), targets, name, is_node)
                require(other != a, "mode mutation")
        # Redirect the native write to a different address without changing the opcode.
        write = int(native[-1], 16)
        bad = bytearray(body)
        bad[write-start+1] ^= 1
        changed = t.disassemble(start, bytes(bad))
        altered = {i.address: d for i, d in operands(changed, start, end).values()}
        require(altered[write] != WRITE, "unchanged target")
        try:
            policy(changed, altered, name, True)
        except ValueError:
            pass
        else:
            raise ValueError("accepted redirected write")
        # Replace SETNE with SETE on the early increment path.
        choose, = [i for i in ins if i.mnemonic == "setne"]
        bad = bytearray(body)
        bad[choose.address-start+1] ^= 1
        try:
            policy(t.disassemble(start, bytes(bad)), refs, name, True)
        except ValueError:
            pass
        else:
            raise ValueError("accepted inverted increment")
        print(name, hex(site), "->", hex(start), hex(end), "native", len(body), "rust", len(src),
              "extent-mismatch", "relocations", len(rel))
        print("native", *native)
        print("object", *local)
        print("target", sha(body), "object", sha(src))
        records[name] = dict(caller=caller, site=site, fde=t.fdes[start], target_sha256=sha(body),
                             target_hex=body.hex(), source_offset=len(bodies), source_length=len(src),
                             source_sha256=sha(src), relocations=rel, comparison_mode="extent-mismatch",
                             targets=[[hex(i), hex(d), hex(t.relative.get(d, d))] for i,d in refs.items()],
                             native=native, local=local)
        bodies += src
    print("detected 18 mask bit changes, 3 inverted increments and 3 redirected writes")
    print("decision pairs per function", len(reference), Counter(v[2] for v in reference.values()))
    print("mode residues, named", [m for m in range(32) if reference[m,0][0]])
    for effect in ("set2", "destroy", "set1"):
        print("tag 0", effect, [m for m in range(32) if reference[m,0][2] == effect])
    return records, bodies


if __name__ == "__main__":
    print("RE-009 #3923 Linux x86-64 node #115", SHA)
    print(" ".join(FLAGS))
    a = build()
    require(a == build(), "second object")
    print("identical objects", sha(a))
    target = Target()
    db = batch_links(target)
    rows, blob = analyze(target, a)
    data = dict(target=SHA, batch_refs=db, command=FLAGS, probe=sha((HERE/"probe.rs").read_bytes()), rows=rows)
    for filename, result in [("records.json", (json.dumps(data, indent=2)+"\n").encode()), ("stores.bin", blob)]:
        if sys.argv[1:] == ["--register"]:
            (HERE/filename).write_bytes(result)
        else:
            require(result == (HERE/filename).read_bytes(), filename)
    if sys.argv[1:] == ["--register"]:
        register(rows)
