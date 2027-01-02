"""RE-009 #3910. Nine held-out library helpers for Storage in Linux x86-64 node #115."""
import argparse
import gc
import json
import lzma
from pathlib import Path
from struct import pack
import subprocess
import sys

import capstone as cs

from capture import (ANY, HERE, LENGTH, ROOT, SPAWN, TARGET, TRACE, UTF, check, encode, extract, frame,
                     sha, u)
from predict import Search, raw, signed
from byte_progress import compare

PACKET = "research/work-items/RE-009-i3910-thin39/"
BASE = "033adbcff892e50f49935dc2e744d6922a7ad80b"


def checked(name, b, out):
    if out is None:
        check((HERE/name).read_bytes() == b, "replay "+name)
    else:
        (out/name).write_bytes(b)
    print("PASS", name, len(b), sha(b))


def compiler(directory):
    buf = lzma.decompress((HERE/"compiler.json.xz").read_bytes())
    obj = json.loads(buf)
    log = (HERE/"build.log").read_text().splitlines()
    check(log[0] == "rustc 1.95.0 (59807616e 2026-04-14)" and "host: x86_64-unknown-linux-gnu" in log,
          "rustc identity")
    for p in ("probe.rs", "adapter.rs", "collect.sh"):
        check(sha((HERE/p).read_bytes())+"  "+PACKET+p in log, p+" input")
    vendor = ROOT/"src/node115-base/vendor/anyhow-1.0.86"
    listing = "".join(sha(p.read_bytes())+"  "+str(p.relative_to(vendor))+"\n"
                      for p in sorted((vendor/"src").rglob("*")) if p.is_file())
    check(sha(listing.encode())+"  -" in log, "licensed anyhow source")
    for row in obj["units"].values():
        check(row["sha256"]+"  "+row["file"] in log, "emitted object "+row["file"])
    if directory:
        check(encode(extract(directory)) == buf, "fresh ET_REL capture")
    print("PASS", "fresh" if directory else "saved", "ET_REL export", len(obj["units"]),
          "units", len(obj["content"]), "sections", sha(buf))
    return obj


def hidden(fill):
    data = bytearray((ROOT/u.TARGET).read_bytes())
    check(sha(data) == TARGET == u.SHA256, "Linux x86-64 node #115")
    text = next(s for s in u.sections(data) if s["name"] == ".text")
    for a, n in LENGTH.items():
        off = a+text["offset"]-text["address"]
        data[off:off+n] = bytes([fill])*n
    t = u.Image(bytes(data), u.TARGET_NAMES)
    for a, n in LENGTH.items():
        check(t.body(a, n) == bytes([fill])*n and t.fdes[a]["end"] == a+n, "redacted extent")
        del t.fdes[a]
        check(not any(b < a+n and f["end"] > a for b, f in t.fdes.items()), "no overlapping FDE")
    return t


def predict(obj, fill):
    records = Search(hidden(fill), obj).run()
    print("PASS hidden", hex(fill), "prediction", sha(encode(records[1])))
    return records


def history(row, actual, fn):
    entries = []
    a = row["start"]
    while row:
        check(row["target_body_sha256"] == sha(actual) and (row["start"], row["end"]) ==
              (a, a+len(actual)), "historical extent")
        source = row["source"]
        check(source["encoding"] == "binary", "binary candidate")
        blob = (ROOT/source["path"]).read_bytes()
        i = source["offset"]
        code = blob[i:i+len(actual)]
        check(sha(code) == source["body_sha256"], "historical source")
        placement = row["relocations"]
        fields = json.loads((ROOT/placement["path"]).read_bytes())
        for key in placement["pointer"]:
            fields = fields[key]
        check(all(f.get("width", 4) == 4 and [f["offset"], f["kind"], f["addend"]] in
                  [q[:3] for q in fn["fields"]] for f in fields), "historical RELAs")
        result = compare(code, actual, fields)
        check(result["relocation_qualified"], "historical comparison")
        entries.append(dict(path=source["path"], source_sha256=sha(code),
                            fields=[f["offset"] for f in fields], result=result))
        row = row.get("prior_candidate")
    check(code == raw(fn) and len(entries) == 3 and len(fields) == len(fn["fields"]),
          "unlinked source equals new ET_REL")
    return entries


def frame_info(elf, a, fn):
    rec = elf.frame(a)
    linked, expected = frame(rec), fn["unwind"]
    delta = (len(linked["cfa"])-len(expected["cfa"]))//2
    if a == ANY:
        check(delta == 4 and bytes.fromhex(expected["cfa"]) == u.trimmed(rec["cfa"]),
              "anyhow four trailing CFA_nop bytes")
        expected = dict(expected, cfa=expected["cfa"]+"00000000")
    check(expected == linked and linked["range"] == LENGTH[a], "frame, personality, LSDA")
    out = dict(fde=hex(rec["fde"]), cie=hex(rec["cie_va"]), cfa_padding_delta=delta, linked=linked)
    for label, addr in (("fde", rec["fde"]), ("cie", rec["cie_va"])):
        out[label+"_sha256"] = sha(elf._record_bytes(addr))
    if rec["lsda_va"] is not None:
        off, table = elf._offset(".gcc_except_table", rec["lsda_va"]), rec["lsda"]
        check(table and table == elf.data[off:off+len(table)], "LSDA bytes")
        out.update(lsda=hex(rec["lsda_va"]), lsda_length=len(table), lsda_sha256=sha(table))
    return out


def decode(d, a, body, fields):
    refs = {r["offset"]: r for r in fields}
    decoded, start, corners = [], set(), []
    pos = a
    for ins in d.disasm(body, a):
        start.add(ins.address)
        check(ins.address == pos, "instruction boundary")
        pos += ins.size
        for op in ins.operands:
            if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                k, width, addr = ins.disp_offset, ins.disp_size, pos+op.mem.disp
            elif op.type == cs.CS_OP_IMM and (ins.group(cs.CS_GRP_CALL) or ins.group(cs.CS_GRP_JUMP)):
                if a <= op.imm < a+len(body):
                    corners.append(op.imm)
                    continue
                k, width, addr = ins.imm_offset, ins.imm_size, op.imm
            else:
                continue
            off = ins.address-a+k
            ref = refs.pop(off)
            correction = ref["addend"]+ins.size-k
            # Capstone 5.0.7 reports disp_size=2 for 66 0f 74 /r with
            # ModRM 05. In 64-bit address mode mod=00,r/m=101 uses RIP+disp32.
            # Verify opcode, complete 4-byte field and decoder address here.
            if a == ANY and off == 699:
                check(ins.mnemonic == "pcmpeqb" and bytes(ins.bytes[:4]) == bytes.fromhex("660f7405")
                      and k == 4 and ins.size == 8 and ins.addr_size == 8 and width in (2, 4),
                      "pcmpeqb RIP-relative disp32")
                width = ins.size-k
            check(width == 4 and signed(body, off) == ref["displacement"] and
                  addr == int(ref["destination"], 16) + correction, "decoded effective address")
            decoded.append([off, hex(ins.address), ins.mnemonic, ins.bytes.hex(), hex(addr), correction])
    check(pos == a+len(body) and not refs and all(q in start for q in corners),
          "complete code, operands and local branches")
    return dict(instructions=len(start), local_branches=len(corners), fields=decoded), start


def failures(body, actual, fields, a, notes):
    rejected = []
    for field in fields:
        k, value = field["offset"], field["displacement"]+1
        wrong = body[:k]+pack("<i", value)+body[k+4:]
        check(wrong != actual, "shifted destination")
        rejected.append(k)
    check(body[:-1] != actual and bytes([body[0]^1])+body[1:] != actual, "truncation and opcode")
    alternatives = []
    def reject(offset, value, label):
        rec, = [f for f in fields if f["offset"] == offset]
        check(value != int(rec["destination"], 16), "genuine alternate")
        wrong = body[:offset]+pack("<i", value+rec["addend"]-a-offset)+body[offset+4:]
        check(wrong != actual, label)
        alternatives.append([label, offset, hex(value), sha(wrong)])
    if a == UTF:
        [sibling] = [p for p in notes["utf8_pairs"] if int(p["address"], 16) != a]
        for k, val in zip((34, 63, 70, 103, 110), sibling["data"], strict=True):
            reject(k, int(val, 16), "other UTF-8 formatter")
    if a == SPAWN:
        for loc in notes["adjacent_locations"]["candidates"][1]:
            if loc not in [q["destination"] for q in fields if q["offset"] == 6871]:
                reject(6871, int(loc, 16), "repeated Location")
    if a == ANY:
        for other in notes["anyhow_tables"]["candidates"][4]:
            if other not in [q["destination"] for q in fields if q["offset"] == 359]:
                reject(359, int(other, 16), "other indent table")
    if a == 0x5ca7ea0:
        for key, k in (("length_copies", 562), ("absolute_copies", 573)):
            for other in notes["debug_error_kind"][key]:
                if other not in [q["destination"] for q in fields if q["offset"] == k]:
                    reject(k, int(other, 16), "other "+key)
    return dict(shifted_fields=rejected, opcode=True, truncation=True, alternatives=alternatives)


def evaluate(obj, plan, bodies):
    elf = u.load_target()
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    records, blob = [], b""
    entries = json.loads((HERE/"prior.json").read_bytes())
    check([e["row"]["start"] for e in entries] == list(LENGTH), "fixed scope and order")
    for e in entries:
        row = e["row"]
        a, n = row["start"], LENGTH[row["start"]]
        check(elf.fdes[a]["end"] == row["end"] == a+n and row["component"] == "foundation" and
              row["dependency"] in ("rust-alloc", "rust-std", "vendored-crates"),
              "owner and complete FDE")
        actual, predicted = elf.body(a, n), bodies[a]
        section = obj["roots"][hex(a)]
        fn, fields = obj["content"][section], plan["fields"][hex(a)]
        chain = history(row, actual, fn)
        result = compare(predicted, actual, [])
        check(result["raw_equal"] and result["relocation_bytes"] == 0, "no mask "+hex(a))
        instructions, starts = decode(dis, a, predicted, fields)
        for rec in fields:
            proof = plan["bindings"][rec["reference"]]
            if "arm_offsets" in proof:
                check(all(a+off in starts for off in proof["arm_offsets"]), "valid jump table arms")
        unwind = frame_info(elf, a, fn)
        controls = failures(predicted, actual, fields, a, plan["notes"])
        records.append(dict(id=row["id"], start=a, end=a+n, length=n, section=section, history=chain,
                            frame=unwind, operands=instructions, controls=controls, comparison=result,
                            source_offset=len(blob), source_body_sha256=sha(predicted),
                            target_body_sha256=sha(actual), relocations=[]))
        blob += predicted
        print("PASS", hex(a), n, "bytes", len(fields), "fields", len(chain[0]["fields"]), "prior masks",
              n-chain[0]["result"]["raw_equal_bytes"], "prior errors", unwind["cfa_padding_delta"],
              "CFA padding", unwind.get("lsda_length", 0), "LSDA", sha(predicted))
    return entries, records, blob


def propose(folder, prior, result):
    hashes, rows, shards = {}, [], {}
    text = {
        ANY: "Bracketed anyhow table and literal runs. Trailing four-byte CFA padding difference.",
        UTF: "Two private copies ordered by incoming cells, literal groups and adjacent method tables.",
        0x5ca7ea0: "Consecutive typed vtables and two ErrorKind table families checked.",
        0x5ca84b0: "Complete 42-entry Display table and local arm cells checked.",
        SPAWN: "Two flag locations use a bounded std .bss run with disjoint observers.",
        TRACE: "Cache placement uses the same bounded std .bss run as spawn."
    }
    for item, rec in zip(prior, result["records"], strict=True):
        old, name = item["row"], item["shard"]
        if name not in hashes:
            data = subprocess.check_output(["git", "show", BASE+":"+name])
            hashes[name] = sha(data)
            shards[name] = json.loads(data)["windows"]
        [frozen] = [row for row in shards[name] if row["id"] == old["id"]]
        check(frozen == old, "unchanged original prior")
        row = {k: old[k] for k in ("id", "label", "component", "target", "start", "end",
                                   "target_body_sha256", "dependency")}
        row.update(source=dict(path=PACKET+"placed.bin", encoding="binary", length=rec["length"],
                               offset=rec["source_offset"], body_sha256=rec["source_body_sha256"]),
                   source_kind="Rust 1.95.0 ThinLTO library section with independent static placement",
                   boundary_basis="Full compiler section and node #115 FDE. Nine roots hidden before "
                                  "ELF operand prediction. No text masks. "+
                                  text.get(old["start"], "Independent compiler peers and ELF imports."),
                   evidence=PACKET+"comparison.json", prior_candidate=frozen)
        rows.append(row)
    paths = ["comparison.json", "predictions.json", "placed.bin", "compiler.json.xz", "variants.json"]
    evidence = {PACKET+k: sha((HERE/k).read_bytes()) for k in paths}
    payload = dict(prior_shard_sha256=hashes, windows=rows, data_windows=[], evidence_sha256=evidence)
    path = folder/"replacements.json"
    path.write_bytes((json.dumps(payload, indent=2)+"\n").encode())
    print("PASS sidecar", len(rows), "original rows", BASE, sha(path.read_bytes()))


def main():
    from variants import controls
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--objects", type=Path, help="use fresh rustc linker argument files")
    parser.add_argument("--variants", type=Path, help="compare fresh alternate builds")
    parser.add_argument("--export", type=Path, help="regenerate in an existing directory")
    parser.add_argument("--propose", type=Path, help="emit sidecar for original base from git")
    args = parser.parse_args()
    print("node #115", TARGET, "Python", sys.version.split()[0], "Capstone", cs.__version__)
    obj = compiler(args.objects)
    bodies, plan = predict(obj, 0)
    gc.collect()
    check((bodies, plan) == predict(obj, 0xcc), "redaction invariance")
    gc.collect()
    checked("predictions.json", encode(plan), args.export)
    # All nine predictions are frozen before the original target or prior placements are opened.
    prior, rows, blob = evaluate(obj, plan, bodies)
    extra = controls(obj, plan["notes"], u.load_target(), args.variants)
    counts = dict(length=len(blob), fields=sum(len(r["operands"]["fields"]) for r in rows),
                  bindings=len(plan["bindings"]), prior_masks=sum(len(r["history"][0]["fields"]) for r in rows),
                  gained=sum(r["length"]-r["history"][0]["result"]["raw_equal_bytes"] for r in rows),
                  shifted=sum(len(r["controls"]["shifted_fields"]) for r in rows),
                  rejected_alternatives=sum(len(r["controls"]["alternatives"]) for r in rows),
                  lsda_bytes=sum(r["frame"].get("lsda_length", 0) for r in rows))
    check((counts["length"], counts["fields"], counts["bindings"], counts["prior_masks"],
           counts["gained"], counts["shifted"]) == (15207, 403, 183, 155, 528, 403), "totals")
    result = dict(target_sha256=TARGET, records=rows, summary=counts, control_profiles=extra,
                  placed_sha256=sha(blob), predictions_sha256=sha(encode(plan)),
                  compiler_sha256=sha(encode(obj)), prior_sha256=sha((HERE/"prior.json").read_bytes()))
    checked("placed.bin", blob, args.export)
    checked("comparison.json", encode(result), args.export)
    print("PASS", json.dumps(counts, sort_keys=True))
    if args.propose:
        check(args.export in (None, HERE), "sidecar requires committed artifact paths")
        propose(args.propose, prior, result)


if __name__ == "__main__":
    main()
