"""Data that first-party foundation code points at, and whether a registered window covers it.

Reads the #115 ELF as data (never runs it). For every registered node115 window with component foundation and no
dependency tag, disassembles the target bytes with Capstone and collects each rip-relative operand target (lea, mov,
cmp and every other instruction with a [rip+disp] memory operand). Direct call and jmp targets are code and are left
out. Each target is placed in its ELF section and looked up in:

  data     research/data-windows.json and its shards (any component), [address, address+size)
  vtable   research/work-items/RE-001-node115-foundation-vtable-closure/vtables.tsv (24 bytes + 8 per slot)
  code     a registered code window (any component), for rip-relative function addresses
  got      a .got slot whose R_X86_64_RELATIVE value is the start of or inside a registered code window
  open     none of these

  python3 verify.py [--out DIR]    write refs.tsv and summary.json
"""
import bisect, collections, csv, hashlib, importlib.util, json, struct, sys
from pathlib import Path

import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
_spec = importlib.util.spec_from_file_location(
    "tro", ROOT / "research/work-items/RE-001-node115-foundation-type-reader-owners/verify.py")
tro = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tro)
VTABLES = ROOT / "research/work-items/RE-001-node115-foundation-vtable-closure/vtables.tsv"


def intervals(items):
    items = sorted(items)
    return [a for a, _, _ in items], items


def find(index, x):
    starts, items = index
    i = bisect.bisect_right(starts, x) - 1
    if i >= 0 and items[i][0] <= x < items[i][1]:
        return items[i][2]
    return None


EXPECTED_OFFLINE_LOG_SHA256 = '1d3181623d3c9e13b887157a9ac00a042034ca6e7ae27b6adffd251eaa13ec51'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
        raise AssertionError('offline.log exact mismatch')
    out = Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else PACKET
    blob = tro.ELF.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == tro.SHA
    sec = tro.sections(blob)
    secs = sorted((a, a + s, n) for n, (a, o, s) in sec.items() if s)
    text_a, text_o, _ = sec[".text"]

    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    code = []
    for p in ["research/byte-windows.json"] + reg["shards"]:
        for w in json.loads((ROOT / p).read_text()).get("windows", []):
            if w.get("target") == "node115":
                code.append(w)
    code_ix = intervals([(w["start"], w["end"], w["id"]) for w in code])
    dreg = json.loads((ROOT / "research/data-windows.json").read_text())
    data = list(dreg.get("data_windows", []))
    for p in dreg.get("shards", []):
        data.extend(json.loads((ROOT / p).read_text()).get("data_windows", []))
    data = [d for d in data if d.get("target", "node115") == "node115"]
    data_ix = intervals([(d["address"], d["address"] + d["size"],
                          d["id"] + "|" + d.get("component", "") + ("/" + d["dependency"] if d.get("dependency") else ""))
                         for d in data])
    rel = tro.relative(blob, sec)
    vt = []
    for r in csv.DictReader(VTABLES.open(), delimiter="\t"):
        b = int(r["vtable_va"], 16)
        methods = int(r["slots"]) - (1 if b in rel else 0)
        vt.append((b, b + 24 + 8 * methods, "vtable " + r["vtable_va"]))
    vt_ix = intervals(vt)

    def off(a):
        for n, (sa, so, ss) in sec.items():
            if sa <= a < sa + ss and n not in (".tbss", ".bss"):
                return so + a - sa
        return None

    def kind(t, name):
        o = off(t)
        if name == ".data.rel.ro":
            if t in rel and (t + 8) not in rel:
                ln = struct.unpack("<Q", blob[o + 8:o + 16])[0]
                po = off(rel[t])
                txt = blob[po:po + ln] if po is not None and ln < 4096 else b""
                if txt.endswith(b".rs") and (t + 16) not in rel:
                    return "panic Location"
                if txt.isascii() and (t + 16) in rel:
                    return "str slice array"
                return "pointer and word"
            if t in rel:
                return "pointer array"
            if (t + 24) in rel and struct.unpack("<Q", blob[o:o + 8])[0] == 0:
                return "vtable-shaped, no drop, not listed"
            return "unrelocated words"
        if name == ".rodata":
            b = blob[o:o + 8]
            return "text" if all(32 <= x < 127 or x in (9, 10) for x in b) else "binary"
        if name == ".got":
            return "got slot, relative to unregistered code" if t in rel else "got slot, dynamic symbol"
        return name

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    fp = sorted((w for w in code if w["component"] == "foundation" and not w.get("dependency")),
                key=lambda w: w["start"])
    refs = collections.defaultdict(set)
    nbytes = 0
    for w in fp:
        body = blob[text_o + w["start"] - text_a: text_o + w["end"] - text_a]
        nbytes += len(body)
        for ins in md.disasm(body, w["start"]):
            if ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL):
                continue
            for op in ins.operands:
                if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                    refs[ins.address + ins.size + op.mem.disp].add(w["id"])
    rows = []
    for t in sorted(refs):
        name = next((n for a, e, n in secs if a <= t < e), "?")
        d = find(data_ix, t)
        v = find(vt_ix, t)
        c = find(code_ix, t)
        g = find(code_ix, rel[t]) if name == ".got" and t in rel else None
        status = "data" if d else "vtable" if v else "code" if c else "got slot of registered code" if g else "open"
        rows.append({"target": hex(t), "section": name, "status": status,
                     "kind": kind(t, name) if status == "open" else "",
                     "covered_by": d or v or c or g or "", "referrers": len(refs[t]),
                     "first_referrer": sorted(refs[t])[0]})
    cols = ["target", "section", "status", "kind", "covered_by", "referrers", "first_referrer"]
    with (out / "refs.tsv").open("w", newline="") as fh:
        wr = csv.DictWriter(fh, cols, delimiter="\t", lineterminator="\n")
        wr.writeheader()
        wr.writerows(rows)
    by = collections.Counter((r["section"], r["status"]) for r in rows)
    open_kind = collections.Counter((r["section"], r["kind"]) for r in rows if r["status"] == "open")
    summary = {"target_sha256": tro.SHA, "first_party_foundation_windows": len(fp), "bytes_scanned": nbytes,
               "distinct_rip_relative_targets": len(rows),
               "by_section_and_status": {"%s %s" % k: v for k, v in sorted(by.items())},
               "open_by_kind": {"%s %s" % k: v for k, v in sorted(open_kind.items())}}
    (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
