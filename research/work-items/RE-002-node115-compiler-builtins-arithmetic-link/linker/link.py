"""Link the 16 original Rust function input sections and compare the complete output .text."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET.parent))
from verify import (Image, Object, ROOT, TARGET_SHA, compile_object, find_definition, need,
                    origin, referenced_constant, sha)
from keepalive_source115 import sections

ABS = 0xfff1
START = 0x63efd70


def bind_data(obj, changes):
    """Update only st_shndx and st_value of named, external-to-code data referents."""
    raw = bytearray(obj.data)
    tab = obj.sh[obj.names.index(".symtab")]
    for index, address in changes.items():
        start = tab[4] + index * tab[9]
        struct.pack_into("<HQ", raw, start+6, ABS, address)
    return bytes(raw)


def prepare(lib, out, target, prior):
    lines = subprocess.check_output(["nm", "-A", "--defined-only", "--no-demangle", lib],
                                    stderr=subprocess.DEVNULL, text=True).splitlines()
    objects = {}
    selected = []
    local = defaultdict(dict)
    global_data = {}
    bindings = []
    for row in prior["rows"]:
        member, name = find_definition(lines, row["symbol"])
        if member not in objects:
            raw = subprocess.check_output(["ar", "p", lib, member])
            obj = Object(raw)
            objects[member] = obj, obj.symbols(obj.names.index(".symtab"))
        obj, syms = objects[member]
        func, = [s for s in syms if s["name"] == name and s["info"] & 15 == 2]
        owner = func["section"]
        need(func["size"] == row["bytes"] and func["value"] == 0 and
             sha(obj.contents(owner)) == row["source_body_sha256"], "original whole function section")
        alignment = obj.sh[owner][8]
        need(alignment == row["source_section_alignment"], "original input alignment")
        selected.append({"member":member, "section":obj.names[owner], "symbol":name,
                         "align":alignment, "expected_start":row["start"], "size":func["size"]})
        receipts = {r["offset"]: r for r in row["relocations"]}
        for rel in obj.sh:
            if rel[1] != 4 or rel[7] != owner:
                continue
            need(rel[6] == obj.names.index(".symtab") and rel[9] == 24, "source RELA")
            for pos in range(rel[4], rel[4]+rel[5], 24):
                off, info, addend = struct.unpack_from("<QQq",obj.data,pos)
                idx = info >> 32
                sym = syms[idx]
                ref = sym["name"] or obj.names[sym["section"]]
                receipt = receipts.pop(off)
                need(origin(ref) == origin(receipt["symbol"]) and
                     (info & 0xffffffff,addend) == (receipt["kind"],receipt["addend"]), "identified source reference")
                dest = int(receipt["placement"],16)
                if START <= dest < int(prior["rows"][-1]["end"],16):
                    continue  # The real linker places these referenced function sections.
                if ref.startswith(".LCPI"):
                    data = referenced_constant(obj,sym)
                    need(data == target.read(dest,len(data)), "full source data at specified placement")
                    need(local[member].setdefault(idx,dest) == dest, "one placement per literal")
                else:
                    need(sym["name"] and sym["info"] >> 4 != 0 and
                         global_data.setdefault(ref,dest)==dest, "external data symbol")
        need(not receipts, "complete function relocation list")
    for ref, address in global_data.items():
        defs = [(member, i, sym) for member, (_, syms) in objects.items()
                for i, sym in enumerate(syms) if sym["name"]==ref and sym["section"]!=0]
        need(len(defs)==1, "one promoted writable data definition across input objects")
        member, idx, sym = defs[0]
        if address == 0x6728920:
            need(sym["size"]==4 and objects[member][0].sh[sym["section"]][1]==8, "source feature cache")
        else:
            need(address==0x64ffe00 and sym["size"]==8 and target.relative[address]==0x63f06a0,
                 "verified FMA slot placement and target initializer")
        local[member][idx] = address
    for member,(obj,syms) in objects.items():
        changed = bind_data(obj,local[member])
        check = Object(changed)
        for i,sec in enumerate(obj.sh):
            if sec[2]&4 or sec[1]==4:
                need(check.contents(i)==obj.contents(i),"every source executable section and RELA record intact")
        need(obj.sh==check.sh, "all original section headers including alignment")
        (out/member).write_bytes(changed)
        for idx,address in sorted(local[member].items()):
            symbol=syms[idx]
            bindings.append({"member":member,"symbol":symbol["name"],"symbol_index":idx,
                             "source_section":obj.names[symbol["section"]],"linked_va":hex(address)})
    return selected, list(objects), bindings


def script(rows, packed=False):
    # There is a single output section address. The linker decides all interior
    # padding directly from each original ELF input section's sh_addralign.
    seq = [f'    KEEP("{r["member"]}"("{r["section"]}"))' for r in rows]
    override = " SUBALIGN(1)" if packed else ""
    return "\n".join(["SECTIONS", "{", f"  .text {START:#x} :{override} {{", *seq, "  }",
                      "  /DISCARD/ : { *(.text* .data* .rodata* .bss* .eh_frame* .gcc_except_table*",
                      "                 .debug* .llvm* .note* .comment) }", "}", ""])


def link_once(directory, command, rows, members, label, target, packed=False):
    impl = label+".ld"
    result = label+".elf"
    linker_script = script(rows, packed)
    (directory/impl).write_text(linker_script)
    args = [*command, "-m","elf_x86_64","-static","--build-id=none","--gc-sections",
            "--entry=__umodti3","-T",impl,"-o",result,*members]
    subprocess.run(args,cwd=directory,check=True)
    file = (directory/result).read_bytes()
    text, = [s for s in sections(file) if s["name"]==".text"]
    need(text["address"]==START, "only the requested output base")
    data = file[text["offset"]:text["offset"]+text["size"]]
    syms = subprocess.check_output(["nm","--defined-only","--no-demangle",directory/result],text=True).splitlines()
    addresses = {line.split()[-1]:int(line.split()[0],16) for line in syms if len(line.split())==3}
    entries = [{"symbol":r["symbol"],"output_start":hex(addresses[r["symbol"]]),"size":r["size"]}
               for r in rows]
    gaps = []
    for left,right in zip(entries,entries[1:]):
        begin=int(left["output_start"],16)-START+left["size"]
        end=int(right["output_start"],16)-START
        need(0<=begin<=end<=len(data), "ordered, non-overlapping link output sections")
        gaps.append({"begin":begin, "length":end-begin, "bytes_hex":data[begin:end].hex()})
    return data, {"command":["<linker>",*args[len(command):]], "script":linker_script, "entries":entries,
                  "gaps":gaps, "bytes":len(data), "sha256":sha(data), "compared_target_sha256":sha(target),
                  "equal_bytes":sum(a==b for a,b in zip(data,target)), "whole_equal":data==target}


def measure(lib, scratch, out):
    prior=json.loads((PACKET.parent/"comparison.json").read_text())
    target=(ROOT/"artifacts/node/115/hl-node").read_bytes()
    need(sha(target)==TARGET_SHA,"target digest")
    im=Image(target)
    cap=im.read(START,prior["interval_bytes"])
    rows,members,bindings=prepare(lib,scratch,im,prior)
    sysroot=Path(subprocess.check_output(["rustc","+1.95.0","--print","sysroot"],text=True).strip())
    lld=sysroot/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    command=[str(lld),"-flavor","gnu"]
    positive,binding=link_once(scratch,command,rows,members,"observed",cap)
    wrong=list(rows)
    wrong[0],wrong[1]=wrong[1],wrong[0]
    _,control=link_once(scratch,command,wrong,members,"wrong-order",cap)
    _, packed = link_once(scratch,command,rows,members,"wrong-alignment",cap,packed=True)
    need(binding["whole_equal"] and binding["bytes"]==prior["interval_bytes"] and
         all(observed["output_start"]==source["expected_start"] for observed,source in
             zip(binding["entries"],rows,strict=True)), "complete linked section and symbol locations")
    need(not control["whole_equal"], "swapped input order rejected")
    need(not packed["whole_equal"] and packed["bytes"]==prior["all_function_bytes"],
         "one-byte input alignment removes the inter-function gaps")
    if out:
        out.write_bytes(positive)
    else:
        need((PACKET/"linked-text.bin").read_bytes()==positive,"retained complete linker output")
    return {"target_sha256":TARGET_SHA, "source_elf_alignment":sorted({r["align"] for r in rows}),
            "linker":subprocess.check_output([*command,"--version"],text=True).strip(),
            "linker_sha256":sha(lld.read_bytes()),"data_symbol_bindings":bindings,
            "positive":binding, "wrong_order":control, "wrong_alignment":packed}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive",type=Path)
    parser.add_argument("--emit-text",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        scratch=Path(tmp)
        _,_,command=compile_object(args.archive.resolve(),scratch)
        report=measure(scratch/"libbuiltins.rlib",scratch,args.emit_text)
        report["source_build_command"]=command
    print(json.dumps(report,indent=2,sort_keys=True))
