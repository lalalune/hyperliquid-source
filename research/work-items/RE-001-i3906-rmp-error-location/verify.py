"""Bind conditional tails and inline IO blocks across 40 readers."""
import csv
import hashlib
import json
import re
from pathlib import Path
import runpy
import struct
import sys
import tempfile

import capstone


def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


check_manifest()

sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections
from packet_files import unchanged


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
import subprocess
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-rmp-error-location.json")
index = Path("research/byte-windows.json")
evidence = here / "records.json"
archive = here / "bodies.bin"
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def slots(body, s, rel):
    return [s + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0] for r in rel]


check(sys.argv[1:] in ([], ["--emit"]), "expected optional --emit")
emit = bool(sys.argv[1:])
elf = Path("artifacts/node/115/hl-node").read_bytes()
fde = Path("work/index/node-115-fde.tsv").read_bytes()
check(sha(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
check(sha(fde) == "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447", "index")
ends = {int(r["start_va"], 16): int(r["end_va"], 16)
        for r in csv.DictReader(fde.decode().splitlines(), delimiter="\t") if r["section"] == ".text"}
sec = {s["name"]: s for s in sections(elf)}
shift = sec[".text"]["offset"] - sec[".text"]["address"]


def data(s):
    return elf[s+shift:ends[s]+shift]


def branches(body):
    return [(i.address, i.mnemonic, i.operands[0].imm) for i in decoder.disasm(body, 0)
            if i.mnemonic.startswith("j") and i.mnemonic != "jmp"]


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-rmp-error-location-{s:x}"
    check(not any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    check(all(r["width"] == 4 and r["addend"] == -4 and body[r["offset"]:r["offset"]+4] == bytes(4)
              for r in rel), rel)
    check(slots(dst, s, rel) == expected, key)
    result = compare(body, dst, rel)
    check(result["relocation_qualified"] and branches(body)[1:] == branches(dst)[1:], key)
    for pos in range(len(dst)):
        bad = bytearray(dst)
        bad[pos] ^= 1
        masked = any(r["offset"] <= pos < r["offset"]+4 for r in rel)
        check(compare(body, bad, rel)["relocation_qualified"] == masked, pos)
        check(not masked or slots(bad, s, rel) != expected, pos)
    offset = len(archive_data)
    archive_data.extend(body)
    records.append(dict(start=s, end=ends[s], source_offset=offset, symbol=name, relocations=rel,
                        key=key, comparison=result, edges=expected, context=context, branches=branches(dst),
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-alloc",
                         label=f"MessagePack error location cleanup model, original type unknown ({name})",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked callee and destinations",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


slot = 0x64df4a0
rela = sec[".rela.dyn"]
relative = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
check(relative[slot] == 0x635de30, "allocator")
def build(source, mode):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=true",
                        "-Clto=thin", "-Ccodegen-units=4", "-Cllvm-args=-inline-threshold=225", "-Csave-temps", *(["--cfg",mode] if mode else []),"probe.rs"], check=True, cwd=tmp)
        funcs = {}
        offsets = []
        for obj in path.glob("probe.probe.*.rcgu.o"):
            funcs.update(extract(obj,"first|Tree"))
            raw = obj.read_bytes()
            rows = sections(raw)
            names = [r["name"] for r in rows]
            if ".rela.rodata.first" not in names:
                continue
            table = rows[names.index(".rela.rodata.first")]
            sym = rows[names.index(".symtab")]["offset"]
            for p,info,add in struct.iter_unpack("<QQq",raw[table["offset"]:table["offset"]+table["size"]]):
                section,value = struct.unpack_from("<HQ",raw,sym+24*(info>>32)+6)
                check(names[section]==".text.first" and info&0xffffffff==2 and p==4*len(offsets),p)
                offsets.append(value+add-p)
        return funcs,offsets


cases = [
    (0x300c5b0, 16, 0x656b88, 0x39340c0, 0x33be900, [0x33bf0c8, 0x33bf0f9, 0x33bf106]),
    (0x300cb30, 64, 0x656c30, 0x3936850, 0x3197450, [0x31988a3, 0x31988b5, 0x31988cc]),
    (0x30109b0, 16, 0x65718c, 0x3935670, 0x3143860, [0x3144028, 0x3144059, 0x3144066]),
    (0x30112a0, 96, 0x6572a4, 0x3932fd0, 0x333b880, [0x333c048, 0x333c079, 0x333c086]),
    (0x30118d0, 20, 0x657384, 0x392ea10, 0x33a9f90, [0x33aa758, 0x33aa789, 0x33aa796]),
    (0x3011b20, 21, 0x6573d8, 0x3931e80, 0x31f5170, [0x31f5938, 0x31f5969, 0x31f5976]),
    (0x3011b90, 32, 0x6573f4, 0x3937960, 0x331e590, [0x331ed58, 0x331ed89, 0x331ed96]),
    (0x3014250, 56, 0x657704, 0x3932310, 0x3366c00, [0x33673c8, 0x33673f9, 0x3367406]),
    (0x3014bb0, 24, 0x657854, 0x392ea10, 0x3223900, [0x32240c8, 0x32240f9, 0x3224106]),
    (0x3015160, 40, 0x657950, 0x3937600, 0x32f6c40, [0x32f7408, 0x32f7439, 0x32f7446]),
    (0x3015800, 48, 0x657a30, 0x3938130, 0x336ff60, [0x3370728, 0x3370759, 0x3370766]),
    (0x3017120, 24, 0x657c60, 0x392f260, 0x321e2e0, [0x321eaa8, 0x321ead9, 0x321eae6]),
    (0x30174c0, 96, 0x657cd0, 0x3932fd0, 0x3324390, [0x3324b58, 0x3324b89, 0x3324b96]),
    (0x301a160, 16, 0x658130, 0x39340c0, 0x3214370, [0x3214b38, 0x3214b69, 0x3214b76]),
    (0x301d020, 64, 0x6584e8, 0x3936850, 0x33c8970, [0x33c9138, 0x33c9169, 0x33c9176]),
    (0x301f470, 112, 0x658830, 0x392e1f0, 0x3151670, [0x3151e38, 0x3151e69, 0x3151e76]),
    (0x3020d30, 112, 0x658980, 0x392e1f0, 0x30c5820, [0x30c5fe8, 0x30c6019, 0x30c6026]),
    (0x3021010, 96, 0x6589b8, 0x392d320, 0x313d090, [0x313d858, 0x313d889, 0x313d896]),
    (0x3022010, 112, 0x658b40, 0x392e1f0, 0x309d120, [0x309ddd1, 0x309dde0, 0x309ddf2]),
    (0x3022380, 96, 0x658bb0, 0x392d320, 0x30f01f0, [0x30f0ea1, 0x30f0eb0, 0x30f0ec2]),
    (0x3022ec0, 112, 0x658d1c, 0x392e1f0, 0x3055b50, [0x3056801, 0x3056810, 0x3056822]),
    (0x3023290, 96, 0x658d8c, 0x392d320, 0x30c11b0, [0x30c1e61, 0x30c1e70, 0x30c1e82]),
]
source = (here/"probe.rs").read_text()
cases = [
    (0x3005e40,134,1,0x302c170,0x656300),
    (0x30135b0,3,4,0x3002e80,0x657608),
    (0x3013600,3,4,0x3002f50,0x657624),
    (0x30214d0,135,1,0x301a910,0x658a28),
    (0x3022d00,135,1,0x301a910,0x658cc8),
    (0x3033ff0,20,0,0x3026240,0x659a10),
    (0x3034040,18,0,0x3026300,0x659a2c)]
callers = {
    0x3005e40: [
        (0x304daa0, [0x304ee2d, 0x304ee42, 0x304eeb8], [640, 400, 400]),
        (0x3062e00, [0x306372c, 0x306373b, 0x306374d], [600, 120, 600]),
        (0x309aef0, [0x309c87e, 0x309c890, 0x309c8a2], [272, 768, 512]),
        (0x309f9f0, [0x30a0651, 0x30a0663, 0x30a0675], [704, 208, 704]),
        (0x30de3c0, [0x30df021, 0x30df033, 0x30df045], [704, 208, 704]),
        (0x30fc660, [0x30fdf29, 0x30fdf3e, 0x30fdf53], [664, 424, 424]),
        (0x312dd60, [0x312f630, 0x312f678, 0x312f68d], [640, 400, 400]),
        (0x3141c30, [0x3142fbc, 0x3142fcb, 0x3142fdd], [368, 96, 632]),
        (0x31609c0, [0x3162099, 0x31620bd, 0x3162103], [168, 504, 504]),
        (0x3181670, [0x3182a1c, 0x3182a2b, 0x3182a3d], [376, 96, 632]),
        (0x3192f60, [0x3194235, 0x319425a, 0x31942a1], [376, 136, 632]),
        (0x319d240, [0x319f2da, 0x319f358, 0x319f36d], [504, 776, 504]),
        (0x31afc50, [0x31b1012, 0x31b1027, 0x31b1053], [384, 384, 624]),
        (0x31b9840, [0x31badc0, 0x31badd5, 0x31bae14], [592, 352, 352]),
        (0x31be270, [0x31beb62, 0x31beb74, 0x31beb83], [552, 552, 72]),
        (0x31e39e0, [0x31e4641, 0x31e4653, 0x31e4665], [704, 208, 704]),
        (0x31e4680, [0x31e5dd1, 0x31e5de0, 0x31e5df2], [344, 104, 648]),
        (0x32180f0, [0x3219bac, 0x3219c16, 0x3219c59], [656, 416, 416]),
        (0x32253b0, [0x32269e2, 0x32269f4, 0x3226a4e], [256, 736, 496]),
        (0x3256400, [0x3257940, 0x3257955, 0x3257994], [576, 336, 336]),
        (0x3298940, [0x3299590, 0x32995a2, 0x32995b4], [688, 192, 688]),
        (0x32e76c0, [0x32e8a4c, 0x32e8a5b, 0x32e8a6d], [368, 96, 632]),
        (0x32f8150, [0x32f8a31, 0x32f8a40, 0x32f8a52], [568, 48, 568]),
        (0x331b5d0, [0x331ceb7, 0x331cef6, 0x331cf0b], [640, 400, 400]),
        (0x33228e0, [0x3324265, 0x332427a, 0x33242c1], [696, 416, 416]),
        (0x3326250, [0x33275c1, 0x33275d6, 0x3327602], [384, 384, 624]),
        (0x33486f0, [0x3349c70, 0x3349c85, 0x3349cc4], [592, 352, 352]),
        (0x3351410, [0x3352781, 0x3352796, 0x33527c2], [384, 384, 624]),
        (0x33754f0, [0x337705a, 0x337706f, 0x3377084], [656, 896, 656]),
        (0x3384760, [0x3385ce0, 0x3385cf5, 0x3385d34], [592, 352, 352]),
        (0x3385e30, [0x3387206, 0x3387215, 0x3387227], [376, 96, 632]),
        (0x339e820, [0x339ff4c, 0x339ff8a, 0x339ffb3], [624, 384, 384]),
        (0x33a1e20, [0x33a29d1, 0x33a29e0, 0x33a29f2], [600, 120, 600]),
        (0x33a43e0, [0x33a5041, 0x33a5053, 0x33a5065], [704, 208, 704]),
    ],
    0x30135b0: [
        (0x32823e0, [0x32831ff, 0x328320e, 0x3283220], [336, 16, 336]),
    ],
    0x3013600: [
        (0x30cfe00, [0x30d0c1f, 0x30d0c2e, 0x30d0c40], [336, 16, 336]),
    ],
    0x30214d0: [
        (0x335d760, [0x335e82f, 0x335e868, 0x335e885], [1296, 240, 512]),
    ],
    0x3022d00: [
        (0x30a5b80, [0x30a64d4, 0x30a64e6, 0x30a64f8], [624, 352, 896]),
    ],
    0x3033ff0: [
        (0x336b5d0, [0x336e8a5, 0x336e8f3, 0x336e95c], [192, 640, 640]),
    ],
    0x3034040: [
        (0x30acbc0, [0x30afbcb, 0x30afc19, 0x30afc7c], [128, 592, 592]),
    ],
}
for s,k,off,success,table in cases:
    cond = f"a.cast::<u32>().read()=={k}" if k>100 else f"a.add({k}).read()==1<<63"
    funcs,offsets = build(source.replace("CONDITION",cond).replace("OFFSET",str(off)),"")
    body,rel = funcs["first"]
    check([table+d-s for d in struct.unpack_from("<7i",elf,table)]==offsets,table)
    fields = [8,25,43,64] if off else [11,27,45,66]
    for f,p,kind,symbol in zip(rel,fields,[4,2,4,9],["State",".rodata.first","Owned","_rjem_sdallocx"],strict=True):
        check(f["offset"]==p and f["kind"]==kind and symbol in f["symbol"],f)
    branch = "jne" if k>100 else "jno"
    p = fields[0]
    check(branches(body)[0]==(p-2,branch,p+4) and branches(data(s))[0]==(p-2,branch,success-s),s)
    for d in (success,0x3025e80):
        prior, = [w for w in windows if w["start"]==d and w["end"]==ends[d]]
        check(sha(data(d))==prior["target_body_sha256"],d)
    for caller,sites,disps in callers[s]:
        ops = list(decoder.disasm(data(caller),caller))
        calls = [(i.address,ops[j-1].mnemonic,ops[j-1].op_str) for j,i in enumerate(ops)
                 if i.mnemonic=="call" and i.op_str==hex(s)]
        check(calls==[(pc,"lea","rdi, [rsp + "+(hex(d) if d>9 else str(d))+"]")
                      for pc,d in zip(sites,disps,strict=True)],calls)
    print(hex(s),cond,8*off,hex(success),len(callers[s]),offsets)
    register(s,"first",cond,[success,table,0x3025e80,slot],
             dict(callers=callers[s],error=8*off,table_offsets=offsets))
print("registered", len(records), len(archive_data),
      sum(r["comparison"]["raw_equal_bytes"] for r in records),
      sum(r["comparison"]["equal_non_relocation_bytes"] for r in records))
files = {archive: archive_data, evidence: encode(dict(target_sha256=sha(elf), records=records)),
         shard: encode(dict(schema_version=1, windows=selected))}
db = json.loads(index.read_bytes())
for file in (archive, evidence):
    db["evidence_sha256"][str(file)] = sha(files[file])
if str(shard) not in db["shards"]:
    db["shards"].append(str(shard))
files[index] = encode(db)
for file, data in files.items():
    if emit:
        file.write_bytes(data)
    else:
        check(unchanged(file, data), file)
