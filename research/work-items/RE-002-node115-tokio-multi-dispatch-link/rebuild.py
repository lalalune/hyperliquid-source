"""Rebuild the Tokio multi-thread binding and its cleanup from isolated dispatch arms."""
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


def compiler(directory):
    methods, cleanup = [], []
    for obj in sorted(directory.glob("sizeprobe.sizeprobe.*.rcgu.o")):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        prefix = ".text._ZN5tokio7runtime9scheduler12multi_thread6handle6Handle13bind_new_task17"
        for i, sec in enumerate(elf.iter_sections()):
            helper = ".text._ZN4core3ptr166drop_in_place$LT$core..option..Option$LT$tokio..runtime..task..Notified"
            if not sec.name.startswith((prefix, helper)):
                continue
            raw = sec.data()
            rels, = [r for r in elf.iter_sections() if r["sh_type"] == "SHT_RELA" and r["sh_info"] == i]
            syms = elf.get_section(rels["sh_link"])
            fields, names = [], []
            for entry in rels.iter_relocations():
                p, k, add = entry["r_offset"], entry["r_info_type"], entry["r_addend"]
                require(k in (2, 4, 9) and add == -4 and raw[p:p+4] == bytes(4), "relocation")
                name = syms.get_symbol(entry["r_info_sym"]).name
                fields.append((p, k, add))
                names.append(re.sub(r"\.llvm\.\d+$", "", name))
            if sec.name.startswith(helper):
                require(digest(raw) == "c660b86f48be8165a62c9279a3f49393fd6b442427071de0247545684b07313c"
                        and len(fields) == 3, "prior unlinked helper")
                cleanup.append((raw, fields, sec.name[6:].split(".llvm.")[0], names, obj.name, i))
                continue
            require(len(raw) == 227 and len(fields) == 6 and "4bind17" in names[0], "profile")
            methods.append((raw, fields, sec.name[6:], names, obj.name, i))
    require(len(methods) == 2 and len({r[0] for r in methods}) == 1
            and methods[0][1] == methods[1][1], "probe wrappers")
    drop, = cleanup
    return methods, drop


def rebuild(args):
    checked(HERE.parent/"RE-002-node115-tokio-paired-layouts-link/probe.rs", "219631bffacb56066891658ed0709601c8721e8beea5422d92344194917f0b03")
    checked(HERE.parent/"RE-001-node115-foundation-blocking/Cargo.lock",
            "0d93dc24e13c3e08c68a49538b361d5c0f0cdb4c9bc9ff3e851b78108c03712e")
    checked(HERE.parent/"RE-001-node115-foundation-occurrences/Cargo.lock",
            "46e8c35a44a5a6f4f21e05040bbe175c9dd08c04e574430160c24217d1a26db0")
    methods, drop = compiler(args.target_dir)
    node = ROOT/"artifacts/node/115/hl-node"
    data = checked(node, TARGET)
    elf = ELFFile(io.BytesIO(data))
    text, eh = [elf.get_section_by_name(n) for n in (".text", ".eh_frame")]
    base = text["sh_addr"]-text["sh_offset"]
    frames = {}
    pattern = re.compile(rb"^([a-f0-9]+) +[a-f0-9]+ +[a-f0-9]+ FDE .*pc=([a-f0-9]+)\.\.([a-f0-9]+)")
    with subprocess.Popen(["readelf", "--debug-dump=frames", node], stdout=subprocess.PIPE) as child:
        for line in child.stdout:
            found = pattern.search(line)
            if not found:
                continue
            offset, a, b = (int(x, 16) for x in found.groups())
            if text["sh_addr"] <= a < b <= text["sh_addr"]+text["sh_size"]:
                require(a not in frames, "duplicate FDE")
                frames[a] = b, eh["sh_offset"]+offset
        require(child.wait() == 0, "readelf")

    def read(addr):
        return data[addr-base:frames[addr][0]-base]

    links = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"] == 8}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    schedules = [0x2b2d640, 0x2b2d660]

    def dispatch(v, lo, hi):
        call, = [i for i in decoder.disasm(read(v), v)
                 if i.mnemonic in ("call", "jmp") and i.operands[0].type == X86_OP_IMM
                 and lo <= i.operands[0].imm < hi]
        return call.address-v+call.imm_offset, call.operands[0].imm

    # Identify the two constructors for each output callback. This step
    # never disassembles a measured multi-thread wrapper.
    targets = {}
    by_arm = {}
    for v in sorted(frames):
        if not 0x2cd0b60 <= v < 0x2cd3aa0:
            continue
        operand, = [i for i in decoder.disasm(read(v), v)
                    if i.mnemonic == "lea" and i.operands[1].type == X86_OP_MEM
                    and i.operands[1].mem.base == X86_REG_RIP
                    and links.get(i.address+i.size+i.disp+8) in schedules]
        table = operand.address+operand.size+operand.disp
        require(all(links.get(table+8*i) in frames for i in range(7)), "table")
        callback = links[table+24]
        out = pc(read(callback), callback, 1) if len(read(callback)) == 5 and read(callback)[0] == 0xe9 else callback
        arm = schedules.index(links[table+8])
        require((arm, out) not in by_arm, "unique output")
        by_arm[arm, out] = v
        targets[v] = [operand.address-v+operand.disp_offset, table, arm, callback, out]
    require(len(targets) == 28, "constructors")
    arms = {}
    for v in [0x2a5ed30, 0x2b73c20, 0x2787520, 0x2b0cc50, 0x2787490, 0x27874c0, 0x27874f0,
                0x2a66330, 0x2b13a30, 0x2ad6560, 0x2787460, 0x2ad5980, 0x2787550, 0x2b13c40]:
        p, a = dispatch(v, 0x2b3f5d0, 0x2b404b0)
        q, b = dispatch(v, 0x2b3e8b0, 0x2b3f5d0)
        x, left = dispatch(a, 0x2cd0b60, 0x2cd3aa0)
        callback = targets[left][-1]
        right = by_arm[1, callback]
        require(left == by_arm[0, callback], "current-thread")
        arms[b] = [v, p, a, q, b, x, left, right]
    require(len(arms) == len({a[-1] for a in arms.values()}) == 14, "fourteen pairs")
    helper = 0x2aa40e0
    records, alternatives, packed = [], [], bytearray()
    for va in sorted(set(arms) | {helper}):
        inline = va == helper
        raw, refs, name, names, unit, index = drop if inline else methods[0]
        require(frames[va][0] == va+len(raw), "complete FDE")
        fields = []
        if inline:
            donors = sorted(row[2] for row in arms.values())
            for u in donors:
                # The current-thread path emits this panic sequence inline.
                block = bytearray(read(u)[191:216])
                for p, _, _ in refs:
                    block[p-41:p-37] = bytes(4)
                require(block == raw[41:], "independent cleanup sequence")
        else:
            donors = sorted(set(arms)-{va})
        for (p, k, add), label in zip(refs, names, strict=True):
            if inline:
                dst, = {pc(read(u), u, p+150) for u in donors}
            elif p == refs[0][0]:
                dst = arms[va][-1]
            else:
                dst, = {pc(read(u), u, p) for u in donors}
            fields.append([p, k, label, dst, add])
        if not inline:
            require(fields[3][3] == helper and "Notified" in fields[3][2], "registered cleanup")
        image = apply(raw, va, fields)
        end, fde = frames[va]
        target = read(va)
        require(image == target, "unmasked mismatch "+hex(va))
        controls = []
        for i, field in enumerate(fields):
            trial = [r.copy() for r in fields]
            trial[i][3] += 8
            wrong = apply(raw, va, trial)
            require(wrong != target, "shift")
            controls.append([field[0], digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        for other in ([] if inline else sorted(set(targets)-{arms[va][-1]})):
            trial = [r.copy() for r in fields]
            trial[0][3] = other
            wrong = apply(raw, va, trial)
            require(wrong != target, "other constructor")
            alternatives.append([va, refs[0][0], other, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        build = dict(unit=unit, section_index=index, symbol=name, fields=fields, donors=donors,
                     controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
        info = dict(start=va, end=end, length=end-va, fde=fde, component="foundation",
                    dependency="vendored-crates", builds=[build], unlinked_sha256=digest(raw),
                    sha256=digest(image), offset=len(packed), id=f"node115-tokio-multi-dispatch-{va:x}",
                    status="new", before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
        if inline:
            info.update(id="node115-ovf-vendor-2aa40e0", status="upgrade", prior_sha256=digest(raw))
        records.append(info)
        packed.extend(image)
    report = dict(target_sha256=TARGET, schedules=schedules, constructors=targets,
                  arms=arms, alternatives=alternatives, records=records,
                  templates=[dict(unit=obj, section_index=i, symbol=s, names=n, sha256=digest(r))
                             for r, _, s, n, obj, i in methods],
                  code_bytes=len(packed), code_sha256=digest(packed))
    return {"linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)
