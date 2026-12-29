#!/usr/bin/env python3
"""MIT; RE-001 #11364/#3929: static EVM visitor unwind comparisons."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
os.chdir(ROOT)
WI = Path("research/work-items")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = WI / "RE-005-node115-bincode-fork-unwind-records/verify.py"
OBJ = WI / "RE-005-node115-bincode-fork-cross-cgu-reloc-placements/rebuild.py"
SRC = Path("src/node115-first-party-byte-census/src/lib.rs")
REG = Path("research/byte-windows/fp-evm.json")
STARTS = [0x22dc290, 0x22dde20, 0x2692a20, 0x44458a0, 0x4445960, 0x5ae3fc0]
FLAGS = ["+1.95.0", "--edition=2021", "--crate-type=rlib",
         "--crate-name=node115_first_party_byte_census", "-C", "opt-level=3",
         "-C", "overflow-checks=yes", "--emit=obj"]
def sha(b): return hashlib.sha256(b).hexdigest()
def need(b, why):
    if not b: raise ValueError(why)
def diffs(a,b):
    return [i for i in range(max(len(a),len(b))) if a[i:i+1] != b[i:i+1]]
def norm(f):
    need(len(f) >= 17, "complete FDE")
    # Only the section-relative CIE back-pointer and relocated pc_begin.
    return f[:4] + bytes(8) + f[12:]
def records(data):
    pos = 0
    while pos + 4 <= len(data):
        n = struct.unpack_from("<I", data, pos)[0]
        if not n: break
        need(n != 0xffffffff and pos+4+n <= len(data), "bounded DWARF32 record")
        yield pos, data[pos:pos+4+n]
        pos += 4+n
def run(cmd):
    return subprocess.check_output(cmd, text=True).strip()

def collect():
    api = runpy.run_path(str(BASE))
    Object = runpy.run_path(str(OBJ))["Object"]
    target = api["Target"](Path("artifacts/node/115/hl-node").read_bytes())
    ver = run(["rustc", "+1.95.0", "--version"])
    need(ver == "rustc 1.95.0 (59807616e 2026-04-14)", "pinned compiler")
    builds = []
    for unused in range(2):
        with tempfile.TemporaryDirectory(prefix=".rebuild-", dir=HERE) as tmp:
            out = Path(tmp) / "census.o"
            subprocess.run(["rustc", *FLAGS, str(SRC), "-o", str(out)], check=True)
            builds.append(out.read_bytes())
    need(builds[0] == builds[1], "two independent object builds")
    obj = Object(builds[0])
    ehidx, = [i for i in range(len(obj.sh)) if obj.section_name(i) == ".eh_frame"]
    eh = obj.section(ehidx)
    rels = {r[0]: r for r in obj.rel[ehidx]}
    cies, frames = {}, {}
    for off, raw in records(eh):
        cid = struct.unpack_from("<I", raw, 4)[0]
        if not cid:
            cies[off] = raw
        else:
            rel = rels[off+8]
            roff, kind, add, sym = rel
            name, typ, idx, val, sz = obj.syms[sym]
            need(kind == 2 and raw[8:12] == bytes(4), "PC32 FDE relocation")
            frames.setdefault(idx, []).append((off, raw, off+4-cid, rel, val+add))
    registry = json.loads(REG.read_text(encoding="utf-8"))["windows"]
    selected = [next(w for w in registry if w["start"] == x) for x in STARTS]
    outputs = []
    for w in selected:
        start, size = w["start"], w["end"] - w["start"]
        token = ("evm_precompile_outcome" if start == 0x2692a20 else "evm_tx_type")
        form = "visit_str_json" if start in (0x22dde20, 0x4445960) else "visit_str_rmp"
        hits = [s for s in obj.syms if s[1] == 2 and token in s[0] and form in s[0]]
        need(len(hits) == 1, "unique symbol")
        name, _, idx, val, sz = hits[0]
        body = obj.section(idx)
        need(val == 0 and sz == size == len(body), "complete STT_FUNC")
        tbody = target.body(start, size)
        need(sha(tbody) == w["target_body_sha256"], "registry target digest")
        need(sha(body) == w["prior_candidate"]["source"]["body_sha256"], "prior compiler-body binding")
        mask, bodyrels = set(), []
        for off, kind, add, sym in obj.rel[idx]:
            need(kind in (2,4,9) and 0 <= off <= size-4 and add == -4, "code relocation")
            mask.update(range(off,off+4))
            bodyrels.append(dict(offset=off, width=4, type=kind, addend=add,
                                 symbol=obj.syms[sym][0], section=obj.section_name(obj.syms[sym][2])))
        bd = diffs(body, tbody)
        need(not set(bd)-mask, "body binding outside actual relocations")
        frame, = frames[idx]
        off, raw, cieoff, rel, value = frame
        need(value == 0, "FDE relocation selects function entry")
        tf = target.fdes[start]
        sec = target.secs[".eh_frame"]
        fileoff = sec["offset"] + tf["fde"] - sec["address"]
        tlen = struct.unpack_from("<I", target.data, fileoff)[0]+4
        traw = target.data[fileoff:fileoff+tlen]
        cie, tcie = cies[cieoff], target.cies[tf["cie"]]
        # The exact zR CIE proves no personality / LSDA augmentation.
        need(cie[8:12] == bytes([1,122,82,0]) and tcie[8:12] == bytes([1,122,82,0]),
             "version 1 zR CIE without personality or LSDA")
        need(cie[12:17] == bytes([1,120,16,1,27]), "CIE alignment, return register and sdata4 pcrel")
        need(raw[16] == traw[16] == 0, "zero FDE augmentation length")
        need(struct.unpack_from("<I", raw, 12)[0] == tf["range"] == size, "FDE/body range binding")
        equal = norm(raw) == norm(traw) and cie == tcie
        need(equal, "normalized unwind equality")
        need(target.table[start] == tf["fde"], "eh_frame_hdr binding")
        controls = {}
        for label, at in [("record_length",0), ("range",12), ("cfa_program",17)]:
            bad = bytearray(raw); bad[at] ^= 1
            controls[label] = norm(bytes(bad)) != norm(traw)
        badcie = bytearray(cie); badcie[13] ^= 1
        controls["cie_data_alignment"] = bytes(badcie) != tcie
        badbody = bytearray(body); badbody[0] ^= 1
        controls["opcode_binding"] = bool(set(diffs(bytes(badbody),tbody))-mask)
        controls["short_body"] = len(body[:-1]) != size
        need(all(controls.values()), "negative controls")
        outputs.append(dict(id=w["id"], component=w["component"], start=hex(start), end=hex(w["end"]),
            symbol=name, object_section=obj.section_name(idx), object_section_index=idx,
            body_size=size, body_sha256=sha(body), target_body_sha256=sha(tbody),
            body_raw_equal=body==tbody, body_raw_difference_offsets=bd,
            body_relocations=bodyrels, body_normalized_equal=True,
            object_fde_section_offset=hex(off), object_fde_file_offset=hex(obj.sh[ehidx][4]+off),
            target_fde_va=hex(tf["fde"]), target_fde_file_offset=hex(fileoff),
            object_cie_section_offset=hex(cieoff), target_cie_va=hex(tf["cie"]),
            target_cie_file_offset=hex(sec["offset"]+tf["cie"]-sec["address"]),
            fde_pc_relocation=dict(offset=rel[0], type=rel[1], addend=rel[2], symbol=obj.syms[rel[3]][0]),
            object_fde_hex=raw.hex(), target_fde_hex=traw.hex(),
            object_cie_hex=cie.hex(), target_cie_hex=tcie.hex(),
            fde_raw_equal=raw==traw, fde_raw_difference_offsets=diffs(raw,traw),
            fde_normalized_equal=True, fde_normalized_hex=norm(raw).hex(),
            range_equal=struct.unpack_from("<I",raw,12)[0]==tf["range"]==size,
            augmentation_program_padding_equal=raw[16:]==traw[16:], cie_raw_equal=cie==tcie,
            lsda=None, personality=None, eh_frame_hdr_binding=True, controls=controls))
    inputs = [BASE,OBJ,REG,Path("tools/elf_index.py")]
    inputs += sorted(Path("src/node115-first-party-byte-census/src").glob("*.rs"))
    # lib.rs uses existing repository modules via #[path].
    import re
    inputs += [SRC.parent / p for p in re.findall(r'#\[path = "([^"]+)"\]', SRC.read_text(encoding="utf-8"))]
    hashes = {str(p.resolve().relative_to(ROOT)):sha(p.read_bytes()) for p in inputs}
    return dict(target_sha256=SHA, component="evm", windows=len(outputs),
        source_inputs=hashes, build_command=["rustc",*FLAGS,str(SRC),"-o","<temporary>/census.o"],
        compiler=ver, python=sys.version.split()[0], binutils=run(["readelf","--version"]).splitlines()[0],
        object_sha256=sha(builds[0]), two_builds_identical=True,
        normalization={"fde_zero_byte_ranges":[[4,8],[8,12]],"cie":"none",
          "body":"only recorded 4-byte ELF relocation fields; destinations not resolved here"},
        totals=dict(code_bytes=sum(r["body_size"] for r in outputs),
          target_fde_bytes=sum(len(bytes.fromhex(r["target_fde_hex"])) for r in outputs),
          distinct_object_fdes=len({r["object_fde_section_offset"] for r in outputs}),
          distinct_cies=len({r["target_cie_hex"] for r in outputs}),
          negative_controls=sum(len(r["controls"]) for r in outputs)),
        records=outputs)

def main():
    output = collect()
    encoded = json.dumps(output,indent=2,sort_keys=True)+"\n"
    if "--write" in sys.argv:
        (HERE/"measurements.json").write_text(encoded, encoding="utf-8")
    else:
        need(encoded == (HERE/"measurements.json").read_text(encoding="utf-8"), "replayed measurements unchanged")
    print(json.dumps(dict(windows=output["windows"], **output["totals"],
        raw_fdes_equal=sum(r["fde_raw_equal"] for r in output["records"]),
        normalized_fdes_equal=sum(r["fde_normalized_equal"] for r in output["records"]),
        cies_equal=sum(r["cie_raw_equal"] for r in output["records"]),
        two_builds_identical=True), sort_keys=True))
if __name__ == "__main__": main()
