"""#3929. Reconcile a pinned node #115 catalogue with the ELF, FDEs and component evidence."""
from collections import Counter, defaultdict
import csv
import gzip
import hashlib
import json
import mmap
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from byte_progress import compare

BASE = Path("research/work-items")
HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = Path("artifacts/node/115/hl-node")
CAT = Path("research/catalogue/byte-coverage.json")
FDE = Path("work/index/node-115-fde.tsv")
PINS = {
    NODE: SHA,
    CAT: "6f9bde5c78524c3cd3b364d36f8a5bc11c31fc299b3ee4524912f233b2f6b4db",
    FDE: "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447",
    Path("research/progress.json"): "ad20e91979aae4dc620ec073a2d2e0c8db19d840edb26fea557c28cdfde02b23",
    Path("research/byte-windows.json"): "d2b22ba578e540717c021a0949aaff54abbca9e03b162812b5c86bf77403ff8f",
}


def check(cond, label):
    if not cond:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def emit(name, data):
    if "--write" in sys.argv:
        (HERE/name).write_text(data)
    else:
        check((HERE/name).read_text() == data, name+" differs")
    print(name, sha(data.encode()))


def emit_json(name, item):
    emit(name, json.dumps(item, sort_keys=True, indent=1)+"\n")


def rows(fp, name):
    """Decode only one array element at a time from a compact, pinned catalogue."""
    key = b'"'+name.encode()+b'":['
    at = fp.find(key, 0)
    check(at >= 0, name)
    fp.seek(at+len(key))
    decoder = json.JSONDecoder()
    import codecs
    utf = codecs.getincrementaldecoder("utf-8")()
    buf = ""
    i = 0
    while True:
        if i >= len(buf)-8192:
            buf = buf[i:]+utf.decode(fp.read(65536))
            i = 0
        if buf[i] == ']':
            return
        try:
            row, j = decoder.raw_decode(buf, i)
        except json.JSONDecodeError:
            extra = fp.read(65536)
            if not extra:
                raise
            buf += utf.decode(extra)
            continue
        yield row
        i = j
        if i == len(buf):
            buf += utf.decode(fp.read(65536))
        check(buf[i] in ',]', "catalogue delimiter")
        i += int(buf[i] == ',')


def scopes(k, meta):
    docs = [Path(x).parent for x in meta["evidence"] if x.endswith('/README.md')]
    if k == "constants":
        f = BASE/"RE-015-node115-constants-denominator/windows.json"
        pairs = [(r["start"], r["end"]) for r in json.loads(f.read_bytes())["windows"]
                 if not r["dependency"]]
    elif k == "dex-registry":
        f = BASE/"RE-007-node115-dex-registry-function-inventory/inventory.json"
        pairs = [(r["start"], r["end"]) for r in json.loads(f.read_bytes())["rows"]
                 if r["decision"] in ("registry", "registered:dex-registry")]
    else:
        which = "function-inventory" if meta["total_function_windows"] and k != "info-api" else "mapped-inventory"
        if k == "serialization":
            which = "serialization-codec-closure"
        selected = [f for f in docs if which in f.name]
        check(len(selected) == 1, (k, selected))
        f = selected[0]/"inventory.tsv"
        pairs = []
        with f.open() as fp:
            for r in csv.DictReader(fp, delimiter="\t"):
                if r.get("set") in ("open", "library"):
                    continue
                if k in ("serialization", "vaults") and r["owner"] != k:
                    continue
                if k == "info-api" and not r["ownership_class"].startswith("info_api_"):
                    continue
                pairs.append((int(r.get("start_va", r.get("start")), 16),
                              int(r.get("end_va", r.get("end")), 16)))
    check(len(set(pairs)) == len(pairs), k+" duplicate")
    if meta["total_function_windows"] is not None:
        check(len(pairs) == meta["total_function_windows"], (k, len(pairs)))
    return set(pairs), str(f), sha(f.read_bytes())


def check_fde(image, eh, r):
    a, b, f, c = [int(r[key], 16) for key in ("start_va", "end_va", "fde_va", "cie_va")]
    p = eh["sh_offset"]+f-eh["sh_addr"]
    length, back, disp, size = struct.unpack_from("<IIiI", image, p)
    check(f+4-back == c and f+8+disp == a and size == b-a == int(r["size"]), "FDE mismatch")
    check(length >= 12 and 0 <= p-eh["sh_offset"] <= eh["sh_size"]-length-4, "FDE bounds")
    return a, b


def main():
    for f, expected in PINS.items():
        with f.open("rb") as data:
            check(hashlib.file_digest(data, "sha256").hexdigest() == expected, str(f))
    print("RE-001-i3929-pair23-B-register #115", SHA)
    print("recorded denominators", sum(v["total_function_windows"] is not None for v in json.loads(Path("research/progress.json").read_bytes())["components"].values()))
    elf_file = NODE.open("rb")
    elf = ELFFile(elf_file)
    image = mmap.mmap(elf_file.fileno(), 0, access=mmap.ACCESS_READ)
    sect = {s.name: s for s in elf.iter_sections() if s.name}
    check(elf.header["e_machine"] == "EM_X86_64" and elf.elfclass == 64, "ELF")
    def body(a, b, section=".text"):
        s = sect[section]
        x, y = a-s["sh_addr"], b-s["sh_addr"]
        check(s["sh_type"] != "SHT_NOBITS" and 0 <= x < y <= s["sh_size"], (section, a, b))
        return image[s["sh_offset"]+x:s["sh_offset"]+y]
    with FDE.open() as fp:
        fdes = dict(check_fde(image, sect[".eh_frame"], r) for r in csv.DictReader(fp, delimiter="\t"))
    check(len(fdes) == 135313, "FDE count")
    print("FDE extents and CIE links checked against .eh_frame", len(fdes), flush=True)
    meta = json.loads(Path("research/progress.json").read_bytes())["components"]
    claims = defaultdict(list)
    scope = {}
    for k, m in meta.items():
        owned, path, digest = scopes(k, m)
        for ab in owned:
            claims[ab].append(k)
        scope[k] = dict(gates=m["gates"], denominator=m["total_function_windows"],
                        inventory=path, inventory_sha256=digest, rows=len(owned),
                        outside_exact_fdes=[hex(a) for a, b in sorted(owned) if fdes.get(a) != b],
                        missing_evidence=[x for x in m["evidence"] if not Path(x).is_file()],
                        recorded_raw=m["raw_equal_bodies"], recorded_normalized=m["normalized_only_bodies"])
    first = defaultdict(dict)
    by_address = {}
    summary = defaultdict(Counter)
    intervals = defaultdict(list)
    disputed = {}
    cat_ids = {}
    states = Counter()
    with CAT.open("rb") as f:
        cat = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        for name in ("extent_mismatches", "windows", "data_windows"):
            for w in rows(cat, name):
                a, b, k, wid = w["start"], w["end"], w["component"], w["id"]
                s = w.get("section", ".text")
                check(w["target"] == "node115" and sha(body(a,b,s)) == w["target_body_sha256"], wid)
                state = ("extent" if name == "extent_mismatches" else
                         "raw" if w["raw_equal"] else "normalized" if w["relocation_qualified"] else "residual")
                if state != "extent":
                    check(b-a == w["bytes"] and w["raw_equal_bytes"] == b-a-len(w["raw_difference_offsets"]), wid)
                    summary[s].update(windows=1, compared=b-a, raw=w["raw_equal_bytes"],
                                      masked=w["relocation_bytes"], residual=len(w["non_relocation_difference_offsets"]))
                    intervals[s].append((a,b))
                if name == "data_windows":
                    continue
                states[state] += 1
                check(a not in by_address, "duplicate start")
                cat_ids[a] = wid
                by_address[a] = (b, k, w.get("dependency"), state)
                if not w.get("dependency"):
                    first[k][a,b] = (wid, state)
                if state in ("extent","residual") or (k == "constants" and not w.get("dependency")):
                    disputed[wid] = w
            print("target hashes checked", name, dict(states), flush=True)
    section_report = {}
    outside = len(image)
    for name, s in sect.items():
        size = s["sh_size"]
        if s["sh_type"] == "SHT_NOBITS":
            section_report[name] = dict(zero_fill=size)
            continue
        outside -= size
        areas = sorted(intervals[name])
        cursor = s["sh_addr"]
        gaps = []
        for a,b in areas+[(cursor+size,cursor+size)]:
            check(a >= cursor, "overlap "+name)
            if a > cursor:
                gaps.append((a-cursor,cursor))
            cursor = b
        gap, at = max(gaps, default=(0,0))
        left = sum(r[0] for r in gaps)
        check(size-left == summary[name]["compared"], "union "+name)
        section_report[name] = dict(file_offset=hex(s["sh_offset"]), size=size, **summary[name],
                                    remaining=left, holes=len(gaps), largest_gap=gap, gap_va=hex(at) if gap else None)
    section_report["_outside_sections"] = dict(size=outside, remaining=outside)
    total = Counter()
    for r in section_report.values():
        total.update({k:r.get(k,0) for k in ("size","remaining","compared","raw","masked","residual","zero_fill")})
    check(total["size"] == len(image) == total["remaining"]+total["compared"], "ELF partition")
    print("section sums", dict(total), flush=True)
    diffs = ["component\tinventory_kind\tstart\tend\tdirection\tregistered_component\tdependency\tstate\tid"]
    for k, m in meta.items():
        owned = {ab for ab in claims if k in claims[ab]}
        current = first[k]
        kind = "denominator" if m["total_function_windows"] is not None else "mapped"
        class_counts = Counter()
        for a,b in sorted(owned):
            if (a,b) in current:
                class_counts[current[a,b][1]] += 1
                continue
            end, owner, dep, state = by_address.get(a, (None,"","","absent"))
            cls = ("absent" if not end else "other_extent" if end != b else "dependency" if dep else "other_owner")
            class_counts[cls] += 1
            diffs.append("\t".join([k,kind,hex(a),hex(b),"inventory_only",owner,dep or "",state,cat_ids.get(a,"")]))
        for a,b in sorted(set(current)-owned):
            wid, state = current[a,b]
            diffs.append("\t".join([k,kind,hex(a),hex(b),"registered_only",k,"",state,wid]))
        scope[k].update(inventory_states=dict(class_counts), registered_states=dict(Counter(st for _,st in current.values())),
                        inventory_only=len(owned-set(current)), registered_only=len(set(current)-owned),
                        shared_claims=sum(len(claims[ab]) > 1 for ab in owned))
        print(k, kind, len(owned), dict(class_counts), "registered only", len(set(current)-owned))
    overlaps = ["start\tend\tclaimants"]+["\t".join([hex(a),hex(b),",".join(sorted(names))])
                    for (a,b),names in sorted(claims.items()) if len(names) > 1]
    owner_status = defaultdict(Counter)
    ledger = BASE/"RE-001-node115-function-owners/owners.tsv.gz"
    with gzip.open(ledger, "rt") as fp:
        for r in csv.DictReader(fp, delimiter="\t"):
            a,b = int(r["start_va"],16),int(r["end_va"],16)
            check(fdes.get(a)==b, "owner FDE")
            end, _, dep, status = by_address.get(a,(None,None,None,"absent"))
            bucket = ("no_start" if end is None else "unequal_bound" if end!=b else "extent" if status=="extent"
                      else "dependency" if dep else "first_party")
            owner_status[r["class"]][bucket] += 1
    emit_json("coverage.json", dict(target_sha256=SHA, components=scope, owner_snapshot_sha256=sha(ledger.read_bytes()),
                                  owner_snapshot_classes=owner_status, text_states=states, sections=section_report, totals=total))
    emit("differences.tsv","\n".join(diffs)+"\n")
    emit("shared.tsv","\n".join(overlaps)+"\n")
    contested(body, fdes, sect, image)
    inspect_candidates(disputed, body, fdes, by_address, cat_ids)

def inspect_candidates(disputed, body, fdes, by_address, cat_ids):
    names = set(disputed)
    main = json.loads(Path("research/byte-windows.json").read_bytes())
    root = Path.cwd()

    original = "35d79be11c0ab48534c2b91e1b51b400786cb433"

    def earlier(path):
        return json.loads(subprocess.check_output(["git", "show", original+":"+path]))

    past = earlier("research/byte-windows.json")

    def pinned(p):
        path = Path(p).resolve()
        check(path.is_relative_to(root), "external evidence")
        blob = path.read_bytes() if path.exists() else b""
        expected = (past if historical else main)["evidence_sha256"][p]
        if historical and sha(blob)!=expected:
            blob = subprocess.check_output(["git", "show", original+":"+p])
        check(sha(blob) == expected, p)
        return blob

    def registry():
        yield from main["windows"]
        for shard in main["shards"]:
            yield from json.loads(Path(shard).read_bytes())["windows"]

    selected = {}
    new = {}
    current = {}
    for row in registry():
        if row["id"] in names:
            check(row["id"] not in selected, "duplicate id")
            selected[row["id"]] = row
        a = row["start"]
        check(a not in current, "duplicate registry start")
        current[a] = row["id"]
        if row["id"] != cat_ids.get(a):
            new[row["id"]] = row
    retired = names - set(selected)
    for region in (past, earlier("research/byte-windows/foundation-indexmap-grow-tags.json")):
        for row in region["windows"]:
            if row["id"] in retired:
                selected[row["id"]] = row
    check(selected.keys() == names, "failed to recover old registry entries")
    print("catalogue IDs superseded in selected set", len(retired), "changed or extra text starts", len(new))
    changed = ["start\told_id\told_state\tnew_id\tnew_state\told_extent\tnew_extent"]
    for a in sorted(cat_ids.keys()-current.keys()):
        changed.append("\t".join([hex(a), cat_ids[a], by_address[a][3], "", "removed", str(by_address[a][0]-a), ""]))
    selected.update(new)
    print("selected registry IDs", len(selected), flush=True)
    with FDE.open() as fp:
        targets = {w["start"] for w in selected.values()}
        frames = {int(r["start_va"],16):r for r in csv.DictReader(fp, delimiter="\t")
                  if int(r["start_va"],16) in targets}
    # Preserve source references, all mask fields and displaced bytes, never pad a candidate.
    cs64 = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    cs64.detail = True
    log = []
    totals = defaultdict(Counter)
    ref_cache = (None, None)
    first_residual = False
    for w in sorted(selected.values(), key=lambda w:w["start"]):
        wid = w["id"]
        historical = wid in retired
        c = disputed.get(wid, w)
        a,b = w["start"],w["end"]
        check(all(w.get(k)==c.get(k) for k in ("component","dependency","start","end","target_body_sha256")), wid)
        target = body(a,b)
        check(sha(target)==w["target_body_sha256"], "target digest "+wid)
        src = w["source"]
        raw = pinned(src["path"])
        if src["encoding"] == "hex":
            raw = bytes.fromhex(raw.decode("ascii"))
        else:
            check(src["encoding"]=="binary", wid)
        off, length = src.get("offset",0), src.get("length",b-a)
        source = raw[off:off+length]
        check(len(source) == length and sha(source) == src["body_sha256"], wid)
        record = dict(id=wid, component=w["component"], dependency=w.get("dependency"),
                      start=hex(a), end=hex(b), target_sha256=sha(target),
                      source=src, evidence=w["evidence"], source_bytes=length, target_bytes=b-a,
                      target_fde_exact=fdes.get(a)==b)
        if a in frames:
            r = frames[a]
            p = int(r["fde_va"],16)
            n = 4+struct.unpack("<I",body(p,p+4,".eh_frame"))[0]
            record["unwind"] = dict(cie=r["cie_va"], fde=r["fde_va"], size=n,
                                    fde_sha256=sha(body(p,p+n,".eh_frame")),lsda=r["lsda_va"] or None)
        if w.get("comparison_mode")=="extent-mismatch":
            check(b-a!=length and not w.get("relocations") and c.get("aligned_byte_comparison") is None, wid)
            state = "extent"
        else:
            ref = w.get("relocations")
            masks = []
            if ref:
                if ref_cache[0] != ref["path"]:
                    ref_cache = (ref["path"], json.loads(pinned(ref["path"])))
                masks = ref_cache[1]
                for key in ref["pointer"]:
                    masks = masks[key]
                if isinstance(masks,dict):
                    masks = [masks]
            outcome = compare(source, target, masks)
            if wid not in new:
                check(all(c[k]==v for k,v in outcome.items()), wid)
            state = ("raw" if outcome["raw_equal"] else "normalized" if outcome["relocation_qualified"] else "residual")
            diffs = outcome["raw_difference_offsets"]
            record.update(relocation_reference=ref, raw_equal_bytes=outcome["raw_equal_bytes"],
                          mask_bytes=outcome["relocation_bytes"], differences=diffs,
                          target_diff_bytes=bytes(target[i] for i in diffs).hex(),
                          source_diff_bytes=bytes(source[i] for i in diffs).hex(),
                          outside_masks=outcome["non_relocation_difference_offsets"])
            if state=="residual" and not first_residual:
                first_residual = True
                i = record["outside_masks"][0]
                bad = bytearray(source)
                bad[i] = target[i]
                check(i not in compare(bytes(bad),target,masks)["non_relocation_difference_offsets"], "residual control")
                print("residual control", wid, "offset", i, "replacing that byte removes this residual")
            if a==0x268fe60:
                verify_chain(target, body, masks, source, ref_cache[1]["sources"][1311], by_address)
        if wid in new:
            prev = by_address.get(a)
            changed.append("\t".join([hex(a),cat_ids.get(a,""),prev[3] if prev else "new", wid,state,
                                        str(prev[0]-a) if prev else "",str(b-a)]))
            continue
        record["superseded"] = historical
        record["state"] = state
        direct = []
        indirect = []
        decoded = 0
        for ins in cs64.disasm(target,a):
            decoded += ins.size
            if not (ins.group(cs.CS_GRP_CALL) or ins.group(cs.CS_GRP_JUMP)):
                continue
            op = ins.operands[0]
            if op.type == cs.x86.X86_OP_IMM:
                if a <= op.imm < b:
                    continue
                direct.append((ins.address-a,hex(op.imm),ins.mnemonic,op.imm in fdes))
            else:
                indirect.append((ins.address-a,ins.mnemonic,ins.op_str))
        record.update(direct_external=direct, indirect=indirect, undecoded_tail=b-a-decoded)
        totals[state].update(count=1, source=length, target=b-a, raw_equal=record.get("raw_equal_bytes",0),
                             nonreloc=len(record.get("outside_masks",[])), direct=len(direct), indirect=len(indirect),
                             exact_fdes=int(record["target_fde_exact"]), lsda=int(bool(record.get("unwind",{}).get("lsda"))),
                             undecoded_tail=b-a-decoded)
        log.append(json.dumps(record,sort_keys=True,separators=(",",":")))
    check(first_residual, "no residual")
    emit("changed.tsv","\n".join(changed)+"\n")
    emit("candidates.jsonl","\n".join(log)+"\n")
    print("extent, residual and constants comparisons", json.dumps(totals, sort_keys=True))


def verify_chain(target, body, masks, source, src, by_address):
    a = 0x268fe60
    offsets = []
    for m in masks:
        field = a+m["offset"]
        val = field+4+struct.unpack_from("<i",target,m["offset"])[0]
        offsets.append([m["offset"],hex(val)])
    check(offsets[0]==[22,"0x1fa8df0"] and offsets[1]==[34,"0x5f29ac"], "chain fields")
    table = body(0x5f29ac,0x5f29ac+20,".rodata")
    expected = src["refers"][1][1]

    def dispatch(raw):
        jumps = [0x5f29ac+d-a for d in struct.unpack("<5i",raw)]
        check(jumps == expected, "jump table changed")
        return jumps

    jumps = dispatch(table)
    check(jumps == [47,300,147,225,125], "dispatch targets")
    writes = [0x268fed3,0x268ffd0,0x268ff37,0x268ff85]
    for tag, addr in enumerate(writes):
        check(body(addr,addr+5)==bytes([0x66,0xc7,0x03,9,tag]), "word write")
        p = a+jumps[tag]
        check(body(p,p+7)==bytes.fromhex("807c247816743d") and p+7+0x3d==addr, "tag route")
    # Check the jump-table and code-body oracles independently.
    try:
        dispatch(bytes([table[0]^1])+table[1:])
    except ValueError:
        print("control: one mutated jump-table bit rejected while body stays unchanged")
    else:
        raise AssertionError("jump corruption accepted")
    check(compare(source,target,masks)["relocation_qualified"] and not compare(source,target,[])["relocation_qualified"],
          "chain mask control")
    bad = bytearray(source)
    bad[writes[1]-a+4] ^= 1
    check(compare(bytes(bad),target,masks)["non_relocation_difference_offsets"] == [writes[1]-a+4],
          "chain discriminant control")
    print("control: Chain unmasked comparison differs; changed output tag survives all masks")
    refs = {va:by_address.get(int(va,16)) for _,va in offsets}
    emit_json("chain.json", dict(start=hex(a), target_sha256=sha(target), mask_offsets_and_targets=offsets,
                               catalogue_at_targets=refs, table_hex=table.hex(), relative_entries=jumps,
                               output_writes=[hex(p) for p in writes], source_table=expected))


def contested(body, fdes, sect, image):
    """Inspect two duplicated, uncompared denominator entries and their concrete callers."""
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {}
    raw = []
    for a in (0x4497bc0, 0x4215940, 0x2a0b970, 0x232dff0, 0x268fe60):
        b = fdes[a]
        data = body(a,b)
        seq = list(md.disasm(data,a))
        check(sum(i.size for i in seq) == len(data), "incomplete decode")
        raw.append(f"FDE {a:#x}..{b:#x} {sha(data)}")
        for i in seq:
            ins[i.address] = i
            raw.append(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    for site, dest in [(0x4497c88,0x4215940), (0x2a0bdc8,0x232dff0), (0x232e5e3,0x16ef450)]:
        i = ins[site]
        check(i.bytes[0] == 0xe8 and i.operands[0].imm == dest and dest in fdes, "callee mismatch")
        raw.append(f"call {site:#x} -> {dest:#x}")
    def lea(site):
        i = ins[site]
        check(i.mnemonic=="lea" and i.operands[1].mem.base==cs.x86.X86_REG_RIP, "not RIP lea")
        return site+i.size+i.disp
    for site, key in [(0x4497bfe,"limit"), (0x4497c65,"trigger"), (0x4497cf4,"tif"),
                      (0x42159b0,"isMarket"), (0x4215a20,"triggerPx"), (0x4215a5d,"tpsl"),
                      (0x4215a80,"sl"), (0x4215ab5,"tp"), (0x232e2fd,"system_txs_by_block")]:
        ptr = lea(site)
        size_instruction = ins[0x232e30c if site==0x232e2fd else site+ins[site].size]
        check(size_instruction.mnemonic=="mov" and size_instruction.operands[1].imm==len(key), "length")
        check(body(ptr,ptr+len(key),".rodata")==key.encode(), "literal")
        raw.append(f"literal {site:#x} -> {ptr:#x} {len(key)} {key}")
    locs = {lea(0x232e366):(627,32), lea(0x2a0be40):(342,49)}
    check(len(locs)==2 and lea(0x2a0be4d)==lea(0x2a0be40), "location count")
    rel = sect[".rela.dyn"]
    for p in range(rel["sh_offset"],rel["sh_offset"]+rel["sh_size"],24):
        va,kind,addend = struct.unpack_from("<QQq",image,p)
        if va not in locs:
            continue
        n,line,col = struct.unpack("<QII",body(va+8,va+24,".data.rel.ro"))
        check(kind==8 and body(addend,addend+n,".rodata")==b"evm_rpc/src/evm_store.rs", "panic source")
        check((line,col)==locs.pop(va), "panic line changed")
        raw.append(f"RELATIVE file+{p:#x} slot {va:#x} -> {addend:#x} evm_rpc/src/evm_store.rs:{line}:{col}")
    check(not locs, "absent source relocation")
    emit("xref.txt","\n".join(raw)+"\n")


if __name__=="__main__":
    main()
