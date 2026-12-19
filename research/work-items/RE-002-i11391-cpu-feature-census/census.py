#!/usr/bin/env python3
"""Census of non-baseline x86-64 instructions in node #115, per complete FDE extent.

Static only: the pinned ELF is read, never executed. Every FDE extent in every
executable section is decoded with Capstone (linear sweep inside the extent) and
each instruction whose mnemonic belongs to an ISA extension beyond the x86-64
baseline (SSE2) is counted, per extent and per extension.

    python3 census.py            re-derive and compare with census.json
    python3 census.py --write    regenerate census.json
    python3 census.py --control  plant POPCNT in a non-dispatched function (in memory) and
                                 require the census to report an unresolved feature extent

For every extent outside the native-library range that holds feature
instructions, the references into it are followed backwards (direct call/jmp/jcc
and RIP-relative operands, up to MAX_DEPTH levels) until each path reaches an
extent that consults a CPU-feature detector: the std_detect cache slots, or a
call into an extent that executes CPUID/XGETBV. Paths that end elsewhere are
reported as unresolved.
"""
from __future__ import annotations

import bisect
import collections
import hashlib
import json
import multiprocessing as mp
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents  # noqa: E402
import byte_progress  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105_896_032
OUT = HERE / "census.json"

GROUPS = {
    "sse3": "addsubpd addsubps haddpd haddps hsubpd hsubps lddqu movddup movshdup movsldup monitor mwait fisttp",
    "ssse3": "pabsb pabsw pabsd palignr phaddw phaddd phaddsw phsubw phsubd phsubsw pmaddubsw pmulhrsw pshufb psignb psignw psignd",
    "sse4.1": "blendpd blendps blendvpd blendvps dppd dpps extractps insertps movntdqa mpsadbw packusdw pblendvb pblendw pcmpeqq "
              "pextrb pextrd pextrq phminposuw pinsrb pinsrd pinsrq pmaxsb pmaxsd pmaxud pmaxuw pminsb pminsd pminud pminuw "
              "pmovsxbw pmovsxbd pmovsxbq pmovsxwd pmovsxwq pmovsxdq pmovzxbw pmovzxbd pmovzxbq pmovzxwd pmovzxwq pmovzxdq "
              "pmuldq pmulld ptest roundpd roundps roundsd roundss",
    "sse4.2": "crc32 pcmpestri pcmpestrm pcmpistri pcmpistrm pcmpgtq",
    "sse4a": "extrq insertq movntsd movntss",
    "popcnt": "popcnt",
    "lzcnt": "lzcnt",
    "bmi1": "andn bextr blsi blsmsk blsr",
    # F3 0F BC decodes as TZCNT; on a CPU without BMI1 it executes as BSF, and GCC
    # emits it as `rep bsf` for generic tuning. It is reported but is not a feature use.
    "tzcnt_or_rep_bsf": "tzcnt",
    "bmi2": "bzhi mulx pdep pext rorx sarx shlx shrx",
    "adx": "adcx adox",
    "movbe": "movbe",
    "aes": "aesenc aesenclast aesdec aesdeclast aesimc aeskeygenassist",
    "pclmul": "pclmulqdq",
    "sha": "sha1rnds4 sha1nexte sha1msg1 sha1msg2 sha256rnds2 sha256msg1 sha256msg2",
    "rdrand": "rdrand",
    "rdseed": "rdseed",
    "cx16": "cmpxchg16b",
    "prfchw": "prefetchw",
    "xsave": "xsave xsaveopt xsavec xrstor",
    # Detection, not feature use: CPUID, and XGETBV behind the CPUID OSXSAVE bit.
    "cpuid": "cpuid",
    "xgetbv": "xgetbv",
}
MNEMONIC = {m: g for g, ms in GROUPS.items() for m in ms.split()}
NOT_FEATURE = {"tzcnt_or_rep_bsf", "cpuid", "xgetbv", "software_popcount"}
DETECTOR_GROUPS = {"cpuid", "xgetbv"}
# GOT slots of the std_detect feature cache pointer and its refresh helper, per
# RE-002-node115-const-hex-avx2-dispatch and RE-002-node115-cpuid-field-map.
STD_DETECT_SLOTS = {0x64DFA60: "std_detect cache pointer slot", 0x64DFA68: "std_detect refresh helper slot"}
MAX_DEPTH = 3
NATIVE = (0x5D0ED60, 0x63EFD55)  # issue #11391: all native-library windows lie in this range


def classify(mnemonic: str, op_str: str) -> str | None:
    group = MNEMONIC.get(mnemonic)
    if group:
        return group
    if mnemonic.startswith("v") and mnemonic not in ("verr", "verw"):
        if "zmm" in op_str or "{k" in op_str:
            return "avx512"
        if "ymm" in op_str:
            return "avx_256"
        return "avx_vex128"
    if mnemonic.startswith("k") and mnemonic[:4] in ("kmov", "kand", "kor", "kxor", "knot", "ksh", "kort", "ktes", "kadd", "kunp"):
        return "avx512"
    return None


def rip_target(addr, size, mn, ops):
    """Direct call/jmp/jcc target or RIP-relative operand target of one instruction, else None."""
    if mn == "call" or mn.startswith("j"):
        return int(ops, 16) if ops.startswith("0x") else None
    k = ops.find("[rip ")
    if k < 0:
        return None
    sign, value = ops[k + 5:ops.index("]", k)].split()
    disp = int(value, 16)
    return addr + size + (disp if sign == "+" else -disp)


def decode(md, code, start):
    """Linear sweep that resumes one byte later after an undecodable byte."""
    pos, invalid = 0, 0
    while pos < len(code):
        last = pos
        for insn in md.disasm_lite(code[pos:], start + pos):
            last = insn[0] - start + insn[1]
            yield insn
        if last == pos:
            invalid += 1
            last = pos + 1
        pos = last
    if invalid:
        yield (None, invalid, None, None)


def scan(job):
    path, extents, wanted = job
    data = path.read_bytes()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows, totals, refs = [], collections.Counter(), []
    lows = [w[0] for w in wanted] if wanted else None
    for start, end, off in extents:
        code = data[off:off + end - start]
        region = "native_" if NATIVE[0] <= start < NATIVE[1] else "rust_or_other_"
        hits, first, swpop = collections.Counter(), {}, set()
        for addr, size, mn, ops in decode(md, code, start):
            if addr is None:
                totals["undecodable_bytes"] += size
                continue
            if wanted is not None:
                t = rip_target(addr, size, mn, ops)
                if t is not None:
                    i = bisect.bisect_right(lows, t) - 1
                    if i >= 0 and t < wanted[i][1] and wanted[i][0] != start:
                        refs.append((wanted[i][0], addr, start, mn))
                continue
            totals["instructions"] += 1
            g = classify(mn, ops)
            if g:
                hits[g] += 1
                first.setdefault(g, f"{addr:#x} {mn} {ops}".strip())
            if mn in ("bsf", "tzcnt", "popcnt"):
                totals[region + mn] += 1
            if "0x5555555555555555" in ops or ops.endswith(", 0x55555555"):
                swpop.add("m1")
            if "0x101010101010101" in ops or ops.endswith(", 0x1010101"):
                swpop.add("h01")
        if swpop == {"m1", "h01"}:
            # SWAR population count: LLVM's lowering of count_ones without POPCNT.
            hits["software_popcount"] += 1
            first.setdefault("software_popcount", "SWAR masks 0x5555.. and 0x0101..")
        hits.pop("tzcnt_or_rep_bsf", None)  # totals only: F3 0F BC is BSF on CPUs without BMI1
        if hits:
            rows.append({"start": start, "end": end, "hits": dict(sorted(hits.items())), "first": dict(sorted(first.items()))})
    return rows, totals, refs


def targets_of(data, extent):
    start, end, off = extent
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = set()
    for addr, size, mn, ops in decode(md, data[off:off + end - start], start):
        if addr is not None:
            t = rip_target(addr, size, mn, ops)
            if t is not None and not start <= t < end:
                out.add(t)
    return out


def derive(data: bytes, workers: int = 16, check_digest: bool = True):
    if check_digest and (len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA256):
        raise SystemExit("target size/SHA-256 mismatch")
    summary, ordered, _ = fde_extents.fde_extents(data)
    secs = {s["name"]: s for s in fde_extents.sections(data)}
    extents, seen = [], set()
    for f in ordered:
        if f["end"] <= f["start"] or (f["start"], f["end"]) in seen:
            continue
        seen.add((f["start"], f["end"]))
        s = secs[f["section"]]
        extents.append((f["start"], min(f["end"], s["address"] + s["size"]), s["offset"] + f["start"] - s["address"]))
    by_start = {e[0]: e for e in extents}
    chunks = [extents[i::workers] for i in range(workers)]
    tmp = ROOT / "work" / f"i11391-cpu-census-{hashlib.sha256(data).hexdigest()[:12]}.bin"
    tmp.parent.mkdir(exist_ok=True)
    tmp.write_bytes(data)
    try:
        with mp.Pool(workers) as pool:
            results = pool.map(scan, [(tmp, c, None) for c in chunks])
            rows, totals = [], collections.Counter()
            for r, t, _ in results:
                rows += r
                totals.update(t)
            rows.sort(key=lambda r: (r["start"], r["end"]))
            feature = {r["start"] for r in rows if set(r["hits"]) - NOT_FEATURE}
            detectors = {r["start"] for r in rows if set(r["hits"]) & DETECTOR_GROUPS}
            refs_into = {}

            def callers(starts):
                need = sorted(s for s in starts if s not in refs_into)
                if not need:
                    return
                wanted = [(s, by_start[s][1]) for s in need]
                got = pool.map(scan, [(tmp, c, wanted) for c in chunks])
                for s in need:
                    refs_into[s] = []
                for _, _, rr in got:
                    for t, site, src, mn in rr:
                        refs_into[t].append((site, src, mn))
                for s in need:
                    refs_into[s].sort()

            # Dispatch check for every feature extent outside the native range.
            profile = {}

            def evidence(src):
                if src not in profile:
                    t = targets_of(data, by_start[src])
                    why = sorted(STD_DETECT_SLOTS[x] for x in t if x in STD_DETECT_SLOTS)
                    why += sorted(f"calls detector extent {x:#x}" for x in t if x in detectors)
                    if src in detectors:
                        why.append("executes CPUID/XGETBV")
                    profile[src] = why
                return profile[src]

            roots = sorted(s for s in feature if not NATIVE[0] <= s < NATIVE[1])
            frontier, depth_of = set(roots), {s: 0 for s in roots}
            for depth in range(1, MAX_DEPTH + 1):
                callers(frontier)
                nxt = set()
                for s in frontier:
                    for _, src, _ in refs_into[s]:
                        if src in depth_of or evidence(src):
                            continue
                        depth_of[src] = depth
                        nxt.add(src)
                frontier = nxt
                if not frontier:
                    break
            callers(feature - set(refs_into))
    finally:
        tmp.unlink()

    def resolve(s, depth, path):
        """True when every reference path into s reaches detector evidence within MAX_DEPTH."""
        refs = refs_into.get(s)
        if refs is None or not refs:
            return False
        ok = True
        for _, src, _ in refs:
            if evidence(src) or src in path:
                continue
            if depth >= MAX_DEPTH or not resolve(src, depth + 1, path | {src}):
                ok = False
        return ok

    for r in rows:
        s = r["start"]
        r["region"] = "native" if NATIVE[0] <= s < NATIVE[1] else "rust_or_other"
        if s in feature:
            r["references"] = [{"site": hex(site), "from_extent": hex(src), "kind": mn,
                                "from_feature_extent": src in feature, "detector_evidence": evidence(src)}
                               for site, src, mn in refs_into[s]]
        if s in feature and r["region"] == "rust_or_other":
            r["dispatch"] = "resolved" if resolve(s, 1, {s}) else "unresolved"
    chain = {hex(s): {"depth": d, "references": [{"site": hex(site), "from_extent": hex(src), "kind": mn,
                                                   "detector_evidence": evidence(src)} for site, src, mn in refs_into[s]]}
             for s, d in sorted(depth_of.items()) if d > 0}
    by_group = collections.defaultdict(collections.Counter)
    for r in rows:
        for g, n in r["hits"].items():
            by_group[g][r["region"] + "_extents"] += 1
            by_group[g][r["region"] + "_instructions"] += n
    doc = {
        "schema": "re002-i11391-cpu-feature-census/v1",
        "target": {"path": "artifacts/node/115/hl-node", "sha256": SHA256, "size": SIZE},
        "capstone": capstone.__version__,
        "fde_extents_scanned": len(extents),
        "fde_records": summary["fde_records"],
        "native_range": [hex(NATIVE[0]), hex(NATIVE[1])],
        "max_depth": MAX_DEPTH,
        "totals": dict(sorted(totals.items())),
        "by_group": {g: dict(sorted(c.items())) for g, c in sorted(by_group.items())},
        "extents_with_hits": len(rows),
        "extents_with_feature_instructions": dict(sorted(collections.Counter(
            r["region"] for r in rows if r["start"] in feature).items())),
        "rust_or_other_dispatch": dict(sorted(collections.Counter(r["dispatch"] for r in rows if "dispatch" in r).items())),
        "rows": rows,
        "intermediate_callers": chain,
    }
    for r in rows:
        r["start"], r["end"] = hex(r["start"]), hex(r["end"])
    return doc


def attribute(doc):
    """Annotate rows with overlapping registered byte windows (informative; not re-derived from the ELF)."""
    reg = byte_progress.load_registry(ROOT)["windows"]
    reg = sorted((w for w in reg if w.get("target") == "node115"), key=lambda w: w["start"])
    starts = [w["start"] for w in reg]
    for r in doc["rows"]:
        lo, hi = int(r["start"], 16), int(r["end"], 16)
        j = max(0, bisect.bisect_right(starts, lo) - 50)
        over = []
        while j < len(reg) and reg[j]["start"] < hi:
            if reg[j]["end"] > lo:
                over.append({"id": reg[j]["id"], "label": reg[j].get("label", "")[:200]})
            j += 1
        r["windows"] = over[:2]
    return doc


def binary_part(doc):
    return {**doc, "rows": [{k: v for k, v in r.items() if k != "windows"} for r in doc["rows"]]}


def dump(doc) -> bytes:
    return (json.dumps(doc, indent=1) + "\n").encode()


# Control site: first instruction of the blake3 Hasher::merge_cv_stack FDE, a
# non-dispatched Rust function (registered window node115-rust-tls-rt-vendored-crates-160b0e0).
CONTROL_VA = 0x160B0E0
POPCNT_EAX = bytes.fromhex("f30fb8c0")  # popcnt eax, eax


def main(argv):
    data = TARGET.read_bytes()
    if "--control" in argv:
        secs = {s["name"]: s for s in fde_extents.sections(data)}
        text = secs[".text"]
        off = text["offset"] + CONTROL_VA - text["address"]
        planted = bytearray(data)
        planted[off:off + 4] = POPCNT_EAX
        doc = derive(bytes(planted), check_digest=False)
        row = next((r for r in doc["rows"] if r["start"] == hex(CONTROL_VA)), None)
        ok = row is not None and row["hits"].get("popcnt") == 1 and row.get("dispatch") == "unresolved"
        print("control:", "planted POPCNT reported as unresolved" if ok else "NOT detected", row and row.get("dispatch"))
        try:
            derive(bytes(planted))
            print("digest guard NOT tripped")
            return 1
        except SystemExit:
            print("control: digest guard rejects the planted image")
        return 0 if ok else 1
    doc = derive(data)
    if "--write" in argv:
        OUT.write_bytes(dump(attribute(doc)))
        print("wrote", OUT.relative_to(ROOT), doc["extents_with_hits"], "extents with hits")
    elif dump(binary_part(json.loads(OUT.read_bytes()))) != dump(doc):
        print("MISMATCH: census.json differs from re-derived census")
        return 1
    print("census OK:", doc["fde_extents_scanned"], "extents,", doc["totals"]["instructions"], "instructions,",
          doc["extents_with_feature_instructions"], "feature extents; rust dispatch", doc["rust_or_other_dispatch"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
