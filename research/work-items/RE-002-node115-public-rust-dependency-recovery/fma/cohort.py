"""Verify that one rustc invocation reproduces all seven placed FMA functions."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from compare import FALLBACK, FUNCTIONS, PACKET, ROOT, SYMBOLS, TARGET_SHA, Image, Object, need, place, sha
from fallback import RODATA, compile_object


def origin(name):
    """LLVM appends the promotion suffix when moving a definition across CGUs."""
    return re.sub(r"\.llvm\.[0-9]+$", "", name)


def main(archive):
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        fallback_obj, fallback_member, command = compile_object(archive, scratch)
        lib = scratch / "libbuiltins.rlib"
        lines = subprocess.check_output(["nm", "-A", "--defined-only", "--no-demangle", lib],
                                        text=True, stderr=subprocess.DEVNULL).splitlines()
        objects = {fallback_member:fallback_obj}

        def defined_object(suffix):
            line, = [line for line in lines if origin(line).endswith(suffix) and
                     line.split()[-2] in ("t", "T", "d", "D", "b", "B")]
            member = line.split(":")[1]
            if member not in objects:
                objects[member] = Object(subprocess.check_output(["ar","p",lib,member]))
            obj = objects[member]
            syms = obj.symbols(obj.names.index(".symtab"))
            symbol, = [s for s in syms if s["name"] == line.split()[-1] and s["section"] != 0]
            return member, obj, syms, symbol

        target = (ROOT/"artifacts/node/115/hl-node").read_bytes()
        need(sha(target)==TARGET_SHA, "Linux x86-64 node #115")
        im = Image(target)
        bodies = (PACKET/"placed.bin").read_bytes()
        original = json.loads((PACKET/"comparison.json").read_text())["entries"]
        layout = {k:v for k,v in SYMBOLS.items() if not k.endswith("CACHE.0")}
        cache_key = "detect16get_cpu_features5CACHE"
        layout[cache_key] = SYMBOLS[cache_key+".0"]
        # Confirm that the promoted CACHE and FUNC are defined in this archive,
        # including the initializer relocation in the writable function pointer.
        cm, co, _, cache = defined_object(cache_key)
        need(cache["size"]==4 and co.sh[cache["section"]][1]==8, "zero-initialized source cache")
        fm, fo, fsyms, funcslot = defined_object("fma3fma4FUNC")
        need(funcslot["size"]==8 and fo.contents(funcslot["section"])==bytes(8), "source function slot")
        frelas = [h for h in fo.sh if h[1]==4 and h[7]==funcslot["section"]]
        frela, = frelas
        need(frela[5] == 24 and frela[9] == 24, "single initializer relocation")
        offset, info, addend = struct.unpack_from("<QQq",fo.data,frela[4])
        ref = fsyms[info>>32]
        ref_name = ref["name"] or fo.names[ref["section"]]
        need(info & 0xffffffff == 1 and addend==offset==0 and ref_name.endswith("fma3fma11initializer") and
             im.relative[layout["fma3fma4FUNC"]] == layout["fma3fma11initializer"], "initialization agrees")
        rows = []
        for (suffix,va), old in zip(FUNCTIONS.items(), original, strict=True):
            member, obj, syms, sym = defined_object(suffix)
            local_layout = dict(layout)
            # Symbols that stay in one CGU use section-symbol relocations. A cross-CGU
            # symbol carries the LLVM suffix; resolve it to the definition in this archive.
            for symbol in syms:
                label = symbol["name"]
                if origin(label) == label:
                    continue
                for key, dest in layout.items():
                    if origin(label).endswith(key):
                        _, _, _, defining = defined_object(key)
                        need(defining["name"]==label, "promoted symbol name joins an archive definition")
                        local_layout[label]=dest
            raw, linked, fields = place(obj,syms,sym,va,local_layout)
            size = len(raw)
            begin = old["placed_file_offset"]
            need(raw==bytes.fromhex(old["source_hex"]) and linked==bodies[begin:begin+size] and
                 im.fde_of(va)==(va,va+size) and im.read(va,size)==linked, "same compilation and placed code")
            rows.append({"member":member, "symbol":sym["name"], "start":hex(va), "bytes":size,
                         "source_sha256":sha(raw), "placed_sha256":sha(linked), "source_relocations":fields})
        # The fallback comes from the same archive returned by compile_object.
        # Match every relocation and source constant against the independent
        # detailed fallback witness and replay all fields against captured data.
        member, obj, syms, sym = defined_object(FALLBACK)
        need(member==fallback_member, "one compilation")
        proof = json.loads((PACKET/"fallback.json").read_text())
        raw = obj.contents(sym["section"])
        need(sym["value"]==0 and sym["size"]==len(raw) and raw==bytes.fromhex(proof["source_hex"]), "raw fallback")
        va = SYMBOLS[FALLBACK]
        fields = []
        linked = bytearray(raw)
        for rel in obj.sh:
            if rel[1]!=4 or rel[7]!=sym["section"]:
                continue
            need(rel[6]==obj.names.index(".symtab") and rel[9]==24, "fallback RELA table")
            for pos in range(rel[4],rel[4]+rel[5],24):
                off,info,addend=struct.unpack_from("<QQq",obj.data,pos)
                literal=syms[info>>32]
                name=literal["name"]
                dest=RODATA[name]
                width=obj.sh[literal["section"]][9]
                at=literal["value"]
                data=obj.contents(literal["section"])[at:at+width]
                need(data==bytes.fromhex(proof["constants"][name]["bytes"])==im.read(dest,width),"full constant")
                need(info & 0xffffffff==2 and addend==-4, "PC32 fallback reference")
                fields.append({"offset":off,"kind":2,"addend":addend,"source_symbol":name,"target_va":hex(dest)})
                struct.pack_into("<i",linked,off,dest+addend-(va+off))
        need(fields==proof["relocations"] and im.fde_of(va)==(va,va+len(raw)) and
             linked==(PACKET/"fallback.bin").read_bytes()==im.read(va,len(raw)), "placed fallback")
        rows.append({"member":member,"symbol":sym["name"],"start":hex(va),"bytes":len(raw),
                     "source_sha256":sha(raw),"placed_sha256":sha(linked),"source_relocations":fields})
        return {"target_sha256":TARGET_SHA, "command":command, "environment":{"RUSTC_BOOTSTRAP":"1"},
                "source_cache":{"member":cm,"name":cache["name"],"bytes":cache["size"]},
                "source_slot":{"member":fm,"name":funcslot["name"],"initializer":ref_name},
                "entries":rows,"total_placed_equal_bytes":sum(r["bytes"] for r in rows),
                "unique_compiler_invocations":1}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive",type=Path)
    print(json.dumps(main(parser.parse_args().archive.resolve()), indent=2, sort_keys=True))
