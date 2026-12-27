"""Compare a shared compiler tail and two separate target exits on normal and unwind paths."""
import csv
import os
import re
import shutil
import tomllib
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile

import capstone


sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections
from packet_files import unchanged


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
import subprocess

EXPECTED_OFFLINE_LOG_EXACT = ['0x5a5b750 7 0x5a5b3b0 0x64e7208 0x5a5b3b0 0x64e7208 0x5a51a80 0x5a41a80 0x64e7208 0x5a51a80 0x64e7208 0x5a51a80 0x63f0a50 0x64df4c0', 'registered 1 0 0 unmatched extent 292 304']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')

extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-duplicated-landing-tail.json")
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
    ident = f"node115-duplicated-landing-tail-{s:x}"
    check(not any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    check(all(r["width"] == 4 and r["addend"] == -4 and body[r["offset"]:r["offset"]+4] == bytes(4)
              for r in rel), rel)
    check(len(body)==292 and len(dst)==304,"bounds")
    check([r["offset"] for r in rel]==[67,87,110,130,149,161,215,237,262,274,282,288],"compiler edges")
    for r,suffix in zip(rel,("6shared","slow","6shared","slow","4tail","4leaf","slow","4tail","slow","4tail","_Unwind_Resume","panic_in_cleanup")):
        check(r["symbol"].endswith(suffix),"symbol")
    targets={(r["offset"]-(2 if r["symbol"] in ("slow",) or r["symbol"].endswith("panic_in_cleanup") else 1)):v for r,v in zip(rel,expected)}
    def walk(image):
        src={i.address:i for i in decoder.disasm(body,0)}
        target={i.address-s:i for i in decoder.disasm(image,s)}
        check(sum(i.size for i in target.values())==304,"decode")
        pending=[(0,0),(184,184),(196,196),(221,233),(226,238),(243,255),(286,298)]
        pairs=set()
        while pending:
            a,b=pending.pop()
            if (a,b) in pairs:
                continue
            pairs.add((a,b))
            check(a in src and b in target,"boundary")
            x,y=src[a],target[b]
            if a==219:
                check(x.mnemonic=="jmp" and x.operands[0].imm==229 and b==219,"compiler join")
                pending.append((229,b))
                continue
            check(x.mnemonic==y.mnemonic,"operation")
            if a in targets:
                check(x.bytes[0]==y.bytes[0] and x.size==y.size,"edge opcode")
                if y.operands[0].type==capstone.CS_OP_MEM:
                    check(y.op_str.startswith("qword ptr [rip") and x.bytes[:2]==y.bytes[:2],"slot")
                    addr=y.address+y.size+y.disp
                else:
                    addr=y.operands[0].imm
                check(addr==targets[a],"destination")
                if x.mnemonic=="jmp" or a in (281,286):
                    continue
            elif x.mnemonic.startswith("j"):
                pending.append((x.operands[0].imm,y.operands[0].imm-s))
                if x.mnemonic=="jmp":
                    continue
            else:
                check(x.bytes==y.bytes,"fixed")
                if x.mnemonic=="ret":
                    continue
            pending.append((a+x.size,b+y.size))
        check({a for a,b in pairs}==set(src) and {b for a,b in pairs}==set(target),"complete")
        check({b for a,b in pairs if a==236}=={226,248},"shared call")
        return sorted(pairs)
    mapping=walk(dst)
    for off in (227,249,286):
        bad=bytearray(dst)
        bad[off]^=1
        try:
            walk(bad)
        except ValueError:
            continue
        raise ValueError("accepted mutation")
    result=dict(source_length=len(body),target_length=len(dst),instruction_pairs=mapping)
    offset = len(archive_data)
    archive_data.extend(body)
    records.append(dict(start=s, end=ends[s], source_offset=offset, symbol=name, relocations=rel,
                        key=key, comparison=result, edges=expected, context=context, branches=branches(dst),
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                         label=f"Landing tail: {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and nested release",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         comparison_mode="extent-mismatch"))
with tempfile.TemporaryDirectory(dir="work") as folder:
    p = Path(folder)
    (p / "probe.rs").write_bytes((here / "probe.rs").read_bytes())
    subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                    "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
                    "-Clto=thin", "-Ccodegen-units=16", "-Cllvm-args=-inline-threshold=450",
                    "-Cllvm-args=-rotation-max-header-size=2", "-Csave-temps", "-Clinker=true",
                    "--out-dir", str(p), str(p / "probe.rs")], check=True)
    funcs = {}
    for obj in p.glob("probe.probe.*rcgu.o"):
        for k,(b,r) in extract(obj,"5Owner").items():
            if len(b)==292 and "drop_in_place" in k:
                funcs[k]=b,r
from map_probe_symbols import portable_name
def stable(symbol):
    if re.fullmatch(r"anon\.[0-9a-f]{32}\.[0-9]+(?:\.llvm\.[0-9]+)?", symbol):
        return "anon." + symbol.split(".")[2]
    return portable_name(symbol)

funcs = {stable(k): (b, [dict(f, symbol=stable(f["symbol"])) for f in fields])
         for k, (b, fields) in funcs.items()}
name, = funcs
def code(addr):
    return {i.address-addr:i for i in decoder.disasm(data(addr),addr)}
rows = [
    (0x5a5b750,[0x5a5b3b0,0x64e7208,0x5a5b3b0,0x64e7208,0x5a51a80,0x5a41a80,0x64e7208,0x5a51a80,0x64e7208,0x5a51a80,0x63f0a50,0x64df4c0],[
        (0x5a46890,47),(0x5a46c40,47),(0x5a77000,417),(0x5a77000,766),
        (0x5a77000,788),(0x5a77000,824),(0x5a991e0,125),
    ]),
]
for s,expected,callers in rows:
    for parent,off in callers:
        call = code(parent)[off]
        check(call.mnemonic=="call" and call.op_str==hex(s),"caller")
    dec = code(s)
    check(dec[7].disp==5280 and dec[23].disp==5272 and dec[39].disp==5266,"selectors")
    check(dec[165].disp==dec[187].disp==5265,"clear")
    check(dec[226].op_str==dec[248].op_str==dec[285].op_str==hex(expected[4]),"landing tails")
    print(hex(s),len(callers),*[hex(t) for t in expected])
    register(s,name,f"entry {s:#x}",expected,dict(callers=callers))
print("registered",len(records),0,0,"unmatched extent",292,304)
files = {archive: archive_data, evidence: encode(dict(target_sha256=sha(elf), records=records)),
         shard: encode(dict(schema_version=1, windows=selected))}
db = json.loads(index.read_bytes())
for file in (archive, evidence):
    db["evidence_sha256"][str(file)] = sha(files[file])
if str(shard) not in db["shards"]:
    db["shards"].append(str(shard))
files[index] = encode(db)
def unlinked(w):
    # A later packet owns this window with a body of full length. It keeps this row.
    prior, src = w["prior_candidate"], w["source"]
    dst = data_of(w["start"])
    body = bytearray(Path(src["path"]).read_bytes()[src["offset"]:src["offset"] + src["length"]])
    fields = json.loads(Path(w["relocations"]["path"]).read_bytes())
    for key in w["relocations"]["pointer"]:
        fields = fields[key]
    check("comparison_mode" not in w and len(body) == len(dst) == w["end"] - w["start"], "superseding extent")
    for f in fields:
        check(f["kind"] in (2, 4, 9, 41, 42), f)  # the four-byte relocation types
        body[f["offset"]:f["offset"] + 4] = dst[f["offset"]:f["offset"] + 4]
    check(body == dst and all(w[k] == prior[k] for k in ("id", "start", "end", "target_body_sha256")), "superseding row")
    return prior


data_of = data
for file, data in files.items():
    if emit:
        file.write_bytes(data)
    elif file == shard:
        live = json.loads(file.read_bytes())
        # The successor's row lives in the shard of its own packet.
        own = {w["id"] for w in selected} - {w["id"] for w in live["windows"]}
        live["windows"] += [unlinked(w) for w in windows if w["id"] in own and "prior_candidate" in w]
        check(live == json.loads(data), file)
    else:
        check(unchanged(file, data), file)
