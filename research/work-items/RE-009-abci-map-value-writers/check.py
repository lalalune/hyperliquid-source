"""Static RE-009 comparison. Only the clean-room Rust probe is compiled."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

from capstone.x86_const import X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-checkpoint-execution"))
from verify import ROOT, SHA, Target, compare, mutations, operands, require, sha

# name, entry, caller, branch, collector, tree next, stride, value offset, column widths
FIELDS = [
    ("token_to_genesis", 0x4da94e0, 0x5aefeb0, 0x5af0133, 0x52b0aa0, 0x5139a50, 96, 8, 8, 88),
    ("token_to_max_supply", 0x4da9cc0, 0x5aefeb0, 0x5af0174, 0x52ece40, 0x51347f0, 16, 8, 8, 8),
    ("validator_to_profile", 0x4da9f80, 0x56751e0, 0x56753db, 0x52be510, 0x5135280, 112, 24, 20, 88),
    ("code_to_referrer", 0x4daa060, 0x56795d0, 0x5679a5f, 0x52d1910, 0x51391c0, 48, 24, 24, 20),
    ("reserve_accumulators", 0x4daa150, 0x5676f80, 0x5676fbc, 0x52ca490, 0x51362c0, 80, 8, 8, 72),
]
TRIPLE = "x86_64-unknown-linux-gnu"
OUT = ROOT / "work/abci-rmp"
PROBE = HERE.parent / "RE-009-node115-abci-rmp-l1map-staking-wide-row-serialize-fields/probe"


def build():
    def run(cmd):
        print("+", *[str(x).replace(str(ROOT) + "/", "") for x in cmd], flush=True)
        subprocess.run(cmd, check=True, cwd=ROOT)

    run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j4",
         "--target", TRIPLE, "--target-dir", OUT, "--manifest-path", PROBE / "fu/Cargo.toml"])
    deps = OUT / TRIPLE / "release/deps"
    args = ["rustc", "+1.95.0", "--target", TRIPLE, "--crate-type=lib", "--edition=2021",
            "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=1", "--emit=obj",
            "-Ldependency=" + str((OUT / "release/deps").relative_to(ROOT)),
            "-Ldependency=" + str(deps.relative_to(ROOT))]
    for lib in ("serde", "rmp_serde"):
        path, = deps.glob("lib" + lib + "-*.rlib")
        args.extend(["--extern", f"{lib}={path.relative_to(ROOT)}"])
    a, b = OUT / "first.o", OUT / "second.o"
    for dest in (a, b):
        run([*args, HERE / "probe.rs", "-o", dest])
    require(a.read_bytes() == b.read_bytes(), "object drift")
    print("identical objects", sha(a.read_bytes()))
    return a


def unwind(obj, symbols, idx, target, start):
    # A PC32 relocation on the FDE initial_location identifies its function.
    rel, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
            if symbols.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
    require(rel["r_info_type"] == 2 and rel["r_addend"] == 0, "FDE relocation")
    frame = obj.get_section_by_name(".eh_frame").data()
    pos = rel["r_offset"] - 8
    fde = target.fdes[start]
    src = frame[pos:pos+32]
    dst = target.read(fde["fde"], 32)
    require(src[:4] == dst[:4] == struct.pack("<I", 28) and src[12:] == dst[12:], "CFI")
    cie = pos + 4 - struct.unpack_from("<I", src, 4)[0]
    header = frame[cie:cie+24]
    require(header == target.read(fde["cie"], 24) and header[:4] == struct.pack("<I", 20), "CIE")
    return dict(**fde, source_fde=src.hex(), native_fde=dst.hex(), cie_bytes=header.hex())


def source(obj, key, target, start):
    symbols = obj.get_section_by_name(".symtab")
    func, = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
             and s.name.startswith(f"_ZN5probe{len(key)}{key}17h")]
    idx = func["st_shndx"]
    section = obj.get_section(idx)
    code = section.data()
    require(func["st_value"] == 0 and func["st_size"] == len(code), "partial body")
    reloc, = obj.get_section_by_name(".rela" + section.name).iter_relocations()
    seq = obj.get_section(symbols.get_symbol(reloc["r_info_sym"])["st_shndx"])
    require("rmp_serde" in seq.name and "11collect_seq17h" in seq.name, "unexpected symbol")
    require(reloc["r_info_type"] == 4 and reloc["r_addend"] == -4, "PLT32")
    row = dict(offset=reloc["r_offset"], width=4, kind=4, addend=-4)
    return code, row, dict(symbol=func.name, collector_symbol=seq.name, collector_size=seq.data_size,
                           unwind=unwind(obj, symbols, idx, target, start))


def decode(t, a):
    return t.disassemble(a, t.body(a))


def caller(t, key, start, parent, site):
    roots = {}
    for root in (0x5480950, 0x5481900):
        edge, = [i.address for i in decode(t, root) if i.mnemonic == "call" and i.op_str == hex(parent)]
        roots[hex(root)] = hex(edge)
    ins = decode(t, parent)
    j, = [k for k, i in enumerate(ins) if i.address == site]
    branch = ins[j]
    require(branch.mnemonic in ("call", "jmp") and branch.op_str == hex(start), key)
    k = max(k for k in range(j) if ins[k].mnemonic == "call")
    require(ins[k].op_str == "0x57cf860", "write_str")
    lea, = [i for i in ins[k-4:k] if i.mnemonic == "lea" and i.operands[1].mem.base == X86_REG_RIP]
    addr = lea.address + lea.size + lea.disp
    require(lea.op_str.startswith("rsi,") and t.read(addr, len(key)) == key.encode(), "key")
    require(any(i.mnemonic == "mov" and i.op_str == f"edx, {len(key):#x}" for i in ins[k-4:k]), "length")
    return dict(exchange_calls=roots, parent=hex(parent), key_va=hex(addr),
                instructions=[f"{i.address:x} {i.mnemonic} {i.op_str}" for i in ins[k-6:j+1]])


def columns(ins, index):
    # Evaluate only the straight-line address expressions returning (rax,rdx)
    # at the common leaf exit, relative to a node base of zero.
    regs = {"rcx": index, "rdx": 0, None: 0}
    for i in ins:
        dst, src = i.operands[:2]
        name = i.reg_name(dst.reg)
        if i.mnemonic == "lea":
            m = src.mem
            regs[name] = regs[i.reg_name(m.base)] + regs[i.reg_name(m.index)] * m.scale + m.disp
        elif i.mnemonic == "add":
            regs[name] += src.imm if src.type == X86_OP_IMM else regs[i.reg_name(src.reg)]
        else:
            require(i.mnemonic == "imul", i.mnemonic)
            regs[name] = regs[i.reg_name(src.reg)] * i.operands[2].imm
    return regs["rax"], regs["rdx"]


def layout(t, seq, tree, stride, value, kw, vw):
    ins = decode(t, seq)
    j, = [j for j, i in enumerate(ins) if i.mnemonic == "call" and i.op_str == hex(tree)]
    step, = [i for i in ins[j-22:j] if i.mnemonic == "lea" and i.op_str.startswith("rax,")
             and i.disp == stride]
    val, = [i for i in ins[j-22:j] if i.address == step.address + 12]
    require(val.mnemonic == "lea" and val.operands[1].mem.base == step.operands[1].mem.base
            and val.disp == value, "deque pair")
    tail = [i for i in decode(t, tree) if i.address >= tree + 0x1c1]
    expr = tail[:next(j for j, i in enumerate(tail) if i.mnemonic == "mov")]
    pairs = [columns(expr, i) for i in (0, 1, 10)]
    require(tuple(b-a for a, b in zip(*pairs[:2])) == (kw, vw), "column stride")
    require(tuple(b-a for a, b in zip(pairs[0], pairs[2])) == (kw*10, vw*10), "last slot")
    return dict(collector=hex(seq), size=len(t.body(seq)), sha256=sha(t.body(seq)),
                deque=[step.op_str, val.op_str], tree=hex(tree), tree_call=hex(ins[j].address),
                leaf=[f"{i.address:x} {i.mnemonic} {i.op_str}" for i in expr],
                slots_0_1_10=pairs, column_widths=[kw, vw])


def measure(t, obj):
    blob = bytearray()
    records = []
    for key, start, parent, site, seq, tree, stride, value, kw, vw in FIELDS:
        code, row, info = source(obj, key, t, start)
        body = t.body(start)
        result = compare(code, body, [row])
        require(result["relocation_qualified"], key)
        calls = operands(decode(t, start), start, start + len(body))
        require(list(calls) == [row["offset"]], "external references")
        call, dest = calls[row["offset"]]
        require(call.mnemonic == "call" and dest == seq, "wrong collector")
        mutations(t, start, code, body, [row])
        records.append(dict(key=key, start=start, end=start+len(body), **info,
                            target_body_sha256=sha(body), source_body_sha256=sha(code),
                            source_offset=len(blob), relocations=[row], comparison=result,
                            stride=stride, caller=caller(t, key, start, parent, site),
                            layout=layout(t, dest, tree, stride, value, kw, vw)))
        print(f"{key} {start:#x}..{start+len(body):#x} raw {result['raw_equal_bytes']}/{len(body)}",
              f"qualified {result['equal_non_relocation_bytes']} PLT32 +{row['offset']} -> {seq:#x}",
              f"stride {stride} tree {tree:#x} widths {kw}/{vw} CFI equal")
        blob.extend(code)
    require(len({r["collector_symbol"] for r in records}) == len(records), "merged specializations")
    require(len({r["source_body_sha256"] for r in records}) == len(records), "duplicate bodies")
    print("all five opcode and masked destination corruption controls passed")
    return bytes(blob), dict(target_sha256=SHA, records=records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print("RE-009 #3923 node #115", SHA, flush=True)
    target = Target()
    with build().open("rb") as stream:
        blob, doc = measure(target, ELFFile(stream))
    for name, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(data == path.read_bytes(), name + " drift")
        print(name, sha(data))
