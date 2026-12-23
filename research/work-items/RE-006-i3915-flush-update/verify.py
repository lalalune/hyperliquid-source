"""RE-006 #3915. Compare tag-8 call order and participant selection in four flushes."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CASES = [
    ("perp_low", 0x593a7a0, 0x54a7160, 0x9ad, 0x93705c),
    ("perp_high", 0x593b2f0, 0x54a7c70, 0x9ad, 0x9370a0),
    ("spot_high", 0x593be40, 0x55c49c0, 0x23b, 0x9370e4),
    ("spot_low", 0x593cad0, 0x55c46c0, 0x23b, 0x937128),
]
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        d = Path(tmp)
        for name in ("stage.rs", "tests.rs"):
            shutil.copyfile(HERE/name, d/name)
        flags = ["rustc", "+1.95.0", "--edition", "2024"]
        subprocess.run(flags+["--test", "stage.rs", "-o", "tests"], cwd=d, check=True)
        log = subprocess.check_output(["./tests", "--test-threads=1"], cwd=d)
        check(b"2 passed; 0 failed" in log, "fixtures")
        subprocess.run(flags+["--crate-type", "rlib", "--emit=obj", "-Ccodegen-units=1",
                              "-Copt-level=3", "-Coverflow-checks=yes", "-Crelocation-model=pie",
                              "stage.rs"], cwd=d, check=True)
        obj = ELFFile(io.BytesIO((d/"stage.o").read_bytes()))
        syms = obj.get_section_by_name(".symtab")
        out = {}
        for name, *_ in CASES:
            sym, = syms.get_symbol_by_name(name)
            section = obj.get_section(sym["st_shndx"])
            rel = obj.get_section_by_name(".rela"+section.name)
            check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                  and sym["st_size"] == section.data_size and section.name == ".text."+name
                  and rel["sh_info"] == sym["st_shndx"], "function extent")
            rows = []
            for r in rel.iter_relocations():
                s = syms.get_symbol(r["r_info_sym"])
                label = s.name or obj.get_section(s["st_shndx"]).name
                rows.append([r["r_offset"], r["r_info_type"], r["r_addend"], label])
            out[name] = section.data(), rows
        return out


def decode(data, a):
    ins = {i.address-a:i for i in CS.disasm(data, a)}
    check(sum(i.size for i in ins.values()) == len(data), "incomplete decode")
    return ins


def verify(ins, expected):
    got = {}
    for offset, text in expected.items():
        i = ins.get(offset)
        check(i is not None, hex(offset))
        value = i.mnemonic+" "+i.op_str
        check(value == text, (hex(offset), text, value))
        got[hex(offset)] = value
    return got


def sites(a, spot, dex):
    # Compare each projection at its own stack offsets. Addresses are never masked.
    if spot:
        target = {
            0x6c:f"lea rax, [rsi + {dex:#x}]", 0x7b:"lea rax, [rsi + 0x80]",
            0x87:f"lea rax, [rsi + {dex+24:#x}]",
            0x514:"movzx r12d, byte ptr [rsp + 0x7c2]", 0x51d:"mov edx, 0x288",
            0x522:"lea rdi, [rsp + 0xb78]", 0x57d:"test r12b, r12b",
            0x580:"lea rax, [rsp + 0xc78]", 0x588:"lea rcx, [rsp + 0xda0]",
            0x590:"cmovne rax, rcx", 0x594:"movups xmm0, xmmword ptr [rax]",
            0x597:"movaps xmmword ptr [rsp + 0x110], xmm0", 0x59f:"mov eax, dword ptr [rax + 0x10]",
            0x5a2:"mov dword ptr [rsp + 0x120], eax", 0x5a9:"mov rsi, qword ptr [rsp + 0xdc8]",
            0x5c1:"test al, al", 0x5c3:f"je {a+0x5ee:#x}",
            0x5cd:f"movzx esi, byte ptr [rax + {dex+0x3da:#x}]",
            0x5db:"lea rcx, [rsp + 0xb78]", 0x5ee:"mov r15, qword ptr [rsp + 0xdd0]",
            0x5f6:"test r15, r15", 0x601:f"je {a+0x891:#x}",
            0x60b:"mov qword ptr [rsp + 0x48], r15", 0x610:"mov rax, qword ptr [rsp + 0xdc8]",
            0x618:"mov qword ptr [rsp + 0x18], rax", 0x669:"call 0x50a8b10",
            0x6de:"call 0x50a8b10", 0x72f:"mov r14, qword ptr [rsp + 0x260]",
            0x74a:"cmp r14, 2", 0x74e:"mov r15, qword ptr [rsp + 0x48]",
            0x757:f"je {a+0x891:#x}", 0x780:"mov qword ptr [rsp + 0x4b0], r15",
            0x788:"mov rax, qword ptr [rsp + 0x18]", 0x78d:"mov qword ptr [rsp + 0x4b8], rax",
            0x7e4:"lea rsi, [rsp + 0x260]", 0x891:"mov rsi, qword ptr [rsp + 0xdc8]",
            0x89e:"lea rdx, [rsp + 0x110]", 0x8bd:"lea rdx, [rsp + 0xb78]",
        }
        obj = {
            0x1a:"movzx ebp, byte ptr [rdx + 0x292]", 0x23:"test bpl, bpl",
            0x26:"setne al", 0x29:"imul rax, rax, 0x128",
            0x30:"mov ecx, dword ptr [rdx + rax + 0x110]", 0x37:"mov dword ptr [rsp + 0x50], ecx",
            0x3b:"movups xmm0, xmmword ptr [rdx + rax + 0x100]",
            0x43:"movaps xmmword ptr [rsp + 0x40], xmm0", 0x48:"lea r14, [rsi + 0x80]",
            0x4f:"mov rsi, qword ptr [rdx + 0x250]", 0x5f:"test al, al", 0x61:"je 0x8b",
            0x63:f"lea r8, [r15 + {dex+24:#x}]",0x6a:f"movzx esi, byte ptr [r15 + {dex+0x3da:#x}]",
            0x79:"mov rcx, r12", 0xbb:"mov edx, 0x288", 0xe3:"cmp qword ptr [rsp + 0x2b8], 0",
            0xf0:"je 0x1c1", 0x10d:"call r13", 0x120:"call r13",
            0x139:"cmp qword ptr [rsp + 0x570], 2", 0x142:"je 0x1c1",
            0x199:"movdqu xmm0, xmmword ptr [rsp + 0x2b0]", 0x1a2:"pshufd xmm0, xmm0, 0x4e",
            0x1a7:"movdqu xmmword ptr [rsp + 0x538], xmm0",
            0x1c1:"mov rsi, qword ptr [rsp + 0x2b0]", 0x1c9:"lea rdx, [rsp + 0x40]",
            0x201:"mov qword ptr [rbx + 0x288], r15", 0x208:"mov qword ptr [rbx + 0x290], r12",
        }
    else:
        target = {
            0x77:f"lea rax, [rbx + {dex:#x}]", 0x95:f"lea rax, [rbx + {dex+24:#x}]",
            0xb7:"imul rax, rsi, 0x510", 0x107:f"cmp r14, qword ptr [rbx + {dex+16:#x}]",
            0x114:f"mov r13, qword ptr [rbx + {dex+8:#x}]",
            0x40b:"movzx r14d, byte ptr [rsp + 0x8ea]", 0x414:"mov edx, 0x278",
            0x419:"lea rbx, [rsp + 0x918]", 0x44a:"test r14b, r14b",
            0x44d:"lea rax, [rsp + 0xa10]", 0x455:"lea rcx, [rsp + 0xb30]",
            0x45d:"cmovne rax, rcx", 0x46e:"movups xmm0, xmmword ptr [rax]",
            0x471:"movaps xmmword ptr [rsp + 0xc0], xmm0", 0x479:"mov eax, dword ptr [rax + 0x10]",
            0x47c:"mov dword ptr [rsp + 0xd0], eax", 0x483:"mov rcx, qword ptr [rsp + 0xb60]",
            0x498:"mov qword ptr [rsp + 0x20], rcx", 0x49d:"test rcx, rcx", 0x4a0:f"je {a+0x75e:#x}",
            0x4a6:"mov rax, qword ptr [rsp + 0xb58]", 0x4ae:"mov qword ptr [rsp + 0x88], rax",
            0x50d:"call 0x50a8630", 0x58d:"call 0x50a8630",
            0x5f0:"mov r14, qword ptr [rsp + 0xf0]",0x60a:"cmp r14, 2",0x616:f"je {a+0x75e:#x}",
            0x63f:"mov rax, qword ptr [rsp + 0x20]",0x644:"mov qword ptr [rsp + 0x330], rax",
            0x64c:"mov rax, qword ptr [rsp + 0x88]",0x654:"mov qword ptr [rsp + 0x338], rax",
            0x6af:"lea rsi, [rsp + 0xf0]",0x75e:"mov rsi, qword ptr [rsp + 0xb58]",
            0x769:"lea rdx, [rsp + 0xc0]",
        }
        obj = {
            0x14:f"mov rsi, qword ptr [rsi + {dex+16:#x}]",0x1b:"cmp rdx, rsi",
            0x2a:"imul r15, rdx, 0x510",0x31:f"add r15, qword ptr [r12 + {dex+8:#x}]",
            0x39:"movzx ebp, byte ptr [rcx + 0x282]",0x42:"test bpl, bpl",0x45:"setne al",
            0x48:"lea rax, [rax + rax*8]",0x4c:"shl eax, 5",
            0x4f:"mov ecx, dword ptr [rcx + rax + 0x108]",0x56:"mov dword ptr [rsp + 0x20], ecx",
            0x5a:"movdqu xmm0, xmmword ptr [rbx + rax + 0xf8]",0x63:"movdqa xmmword ptr [rsp + 0x10], xmm0",
            0x6e:"mov edx, 0x278",0x7c:"cmp qword ptr [rsp + 0x270], 0",0x8d:"je 0x15e",
            0xaa:"call rbp",0xbc:"call rbp",0xd4:"cmp qword ptr [rsp + 0x518], 2",0xdd:"je 0x15e",
            0xdf:f"add r12, {dex+24:#x}",0x134:"movdqu xmm0, xmmword ptr [rsp + 0x268]",
            0x13d:"pshufd xmm0, xmm0, 0x4e",0x142:"movdqu xmmword ptr [rsp + 0x4e0], xmm0",
            0x15e:"mov rsi, qword ptr [rsp + 0x268]",0x166:"lea rdx, [rsp + 0x10]",
            0x1a4:"mov qword ptr [r14 + 0x278], r12",0x1ab:"mov qword ptr [r14 + 0x280], r13",
        }
    return target, obj


def reject(call, *args):
    try:
        call(*args)
    except ValueError:
        return
    raise ValueError("negative control accepted")


def target_calls(ins, slots, mapping):
    calls = {}
    for off, (slot, dest) in mapping.items():
        i = ins[off]
        check(i.mnemonic == "call" and i.operands[0].type == capstone.CS_OP_MEM
              and i.operands[0].mem.base == capstone.x86.X86_REG_RIP
              and i.address+i.size+i.disp == slot and slots[slot] == (8, dest), "bad slot")
        calls[hex(off)] = [hex(slot),hex(dest)]
    return calls


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(digest(node) == NODE, "node")
    print("RE-006-i3915-flush-update", NODE, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())
    objects = build()
    check(objects == build(), "different rebuilds")
    print("two builds, layout and 144 path tests per suite")
    image = ELFFile(io.BytesIO(node))
    text = image.get_section_by_name(".text")
    slots = {r["r_offset"]:(r["r_info_type"],r["r_addend"])
             for r in image.get_section_by_name(".rela.dyn").iter_relocations()
             if 0x64e4ee0 <= r["r_offset"] <= 0x64e5b70}
    fdes = {r["start"]:r for r in eh_frame_records(node)[1]}

    def read(va, n):
        pos, = image.address_offsets(va,n)
        return node[pos:pos+n]

    def body(a):
        end = fdes[a]["end"]
        check(text["sh_addr"] <= a < end <= text["sh_addr"]+text.data_size, "text bounds")
        return read(a, end-a)

    out = {"node":NODE,"comparisons":{}}
    bodies = bytearray()
    for name,a,caller,site,table in CASES:
        spot = name.startswith("spot")
        dex = 0x1330 if name.endswith("high") else 0x7c0
        target = body(a)
        raw, rows = objects[name]
        check((len(target),len(raw)) == ((3206,614) if spot else (2883,554)), "extents")
        ref = decode(target,a)
        local = decode(raw,0)
        verify(decode(body(caller),caller), {site:f"call {a:#x}"})
        jump = ref[0x11b if spot else 0x14c]
        check(jump.mnemonic == "lea" and jump.address+jump.size+jump.disp == table,"table")
        entry = read(table+6*4,4)
        check(table+struct.unpack("<i",entry)[0] == a+(0x514 if spot else 0x40b),"tag 8")
        expected = sites(a,spot,dex)
        native, obj = verify(ref,expected[0]), verify(local,expected[1])
        wrong = sites(a,spot,0x7c0 if dex==0x1330 else 0x1330)
        controls = 0
        for code,base,ins,good,bad in [(target,a,ref,expected[0],wrong[0]),(raw,0,local,expected[1],wrong[1])]:
            reject(verify,ins,bad)
            controls += 1
            for offset in good:
                changed = bytearray(code)
                changed[offset+ins[offset].size-1] ^= 1
                reject(verify,decode(changed,base),good)
                controls += 1
        mapping = ({0x5b6:(0x64e4ee0,0x3c0f670),0x5e8:(0x64e5b58,0x3c0e500),
                    0x7f3:(0x64e5b60,0x3c10000),0x8a6:(0x64e5b68,0x3c118e0),
                    0x8c5:(0x64e5b70,0x3c0dea0)} if spot else
                   {0x6c0:(0x64e5b40,0x44896f0),0x771:(0x64e5b48,0x448a370),
                    0x789:(0x64e5b50,0x4487910)})
        calls = target_calls(ref,slots,mapping)
        for slot,dest in mapping.values():
            reject(target_calls,ref,{**slots,slot:(8,dest+1)},mapping)
            controls += 1
        labels = ({0x5b:"status",0x7e:"adjust",0xf9:"spot_copy",0x1bd:"spot_update",
                   0x1d3:"spot_query",0x1ec:"spot_finish"} if spot else
                  {0x96:"perp_copy",0x15a:"perp_update",0x170:"perp_query",0x18f:"perp_finish"})
        check(all([p,9,-4,label] in rows for p,label in labels.items()),"relocation roles")
        diff = [i for i,(x,y) in enumerate(zip(target,raw)) if x!=y]
        out["comparisons"][name] = dict(target=fdes[a],caller=fdes[caller],call=caller+site,
            table=table,slot_six=entry.hex(),target_hash=digest(target),target_sites=native,calls=calls,
            object_hash=digest(raw),object_size=len(raw),object_sites=obj,raw_offset=len(bodies),
            relocations=rows,unequal_common_offsets=diff,target_tail=len(target)-len(raw),controls=controls)
        print(name,hex(a),hex(a+len(target)),len(native),len(obj),"sites",controls,"controls")
        print("same offset", len(raw)-len(diff), "of",len(raw),"vs",len(target),"RELA",len(rows),digest(raw))
        bodies.extend(raw)
    for name,data in (("records.json",(json.dumps(out,indent=2)+"\n").encode()),("raw.bin",bodies)):
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes()==data,name)


if __name__ == "__main__":
    main()
