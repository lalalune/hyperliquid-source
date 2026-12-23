#!/usr/bin/env python3
"""Localize three issue-11390 partial rows: same instructions as a rustc 1.95.0 build, different order.

Static analysis only: the captured binary is read as data and never run.

  sched.py --extract OBJ   copy the finish_grow body and its relocation offsets out of the probe object
  sched.py --write         compare, write records.json and offline.log
  sched.py                 the same, checking that the committed outputs reproduce

Instructions are compared after normalizing RIP displacements, direct branch and call targets and the fs: TLS
offset, which are link-time values. Equal multisets with unequal sequences mean the code differs only in order.
"""
import argparse, collections, hashlib, io, json, re, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WAVE2 = "research/work-items/RE-002-i3929-harness-same-extent-wave2/bodies.bin"
NL = chr(10)
ROWS = (
    dict(window="node115-i3929-hse2-22f3160", address=0x22F3160, size=535, source=WAVE2, offset=29913,
         what="std Once::call_once_force closure, wave2 harness candidate"),
    dict(window="node115-i3929-hse2-29aef60", address=0x29AEF60, size=766, source=WAVE2, offset=50675,
         what="std HashMap Entry::or_default, wave2 harness candidate"),
    dict(window="node115-i3929-hse2-144dd50", address=0x144DD50, size=134, source=WAVE2, offset=779,
         what="alloc RawVecInner::finish_grow, wave2 harness candidate (16-byte element)"),
    dict(window="node115-i3929-hse2-144dd50", address=0x144DD50, size=134,
         source="research/work-items/RE-002-node115-i11390-schedule-order/finish_grow.bin", offset=0,
         what="alloc RawVecInner::finish_grow, this probe (Vec of [u64; 8], tikv-jemallocator 0.6.0 logic)"),
)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def norm(i):
    s = i.mnemonic + " " + i.op_str
    if i.mnemonic == "call" or i.mnemonic.startswith("j"):
        s = re.sub(r"^0x[0-9a-f]+$", "T", s.split(" ", 1)[0] + " " + i.op_str).replace(i.mnemonic + " 0x", i.mnemonic + " T0x")
        s = re.sub(r"T0x[0-9a-f]+", "T", s)
    s = re.sub(r"rip( [+-] 0x[0-9a-f]+)?", "rip+D", s)
    return re.sub(r"fs:\[[^]]*\]", "fs:D", s)


def extract(obj):
    el = ELFFile(open(obj, "rb"))
    [s] = [s for s in el.get_section_by_name(".symtab").iter_symbols() if "finish_grow" in s.name and s["st_size"]]
    body = el.get_section(s["st_shndx"]).data()[s["st_value"]:s["st_value"] + s["st_size"]]
    rel = sorted(r["r_offset"] - s["st_value"] for rs in el.iter_sections()
                 if rs["sh_type"] == "SHT_RELA" and rs["sh_info"] == s["st_shndx"] for r in rs.iter_relocations())
    (HERE / "finish_grow.bin").write_bytes(body)
    (HERE / "finish_grow.json").write_text(json.dumps(dict(symbol=s.name, size=len(body), sha256=digest(body),
                                                            relocation_offsets=rel), indent=1) + NL)
    print("finish_grow", len(body), digest(body))


def render():
    data = NODE.read_bytes()
    assert digest(data) == SHA, "target digest"
    t = ELFFile(io.BytesIO(data)).get_section_by_name(".text")
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    log, out = ["target " + SHA], []
    for r in ROWS:
        src = (ROOT / r["source"]).read_bytes()[r["offset"]:r["offset"] + r["size"]]
        tg = data[t["sh_offset"] + r["address"] - t["sh_addr"]:][:r["size"]]
        A, B = list(md.disasm(tg, 0)), list(md.disasm(src, 0))
        na, nb = [norm(i) for i in A], [norm(i) for i in B]
        ca, cb = collections.Counter(na), collections.Counter(nb)
        moved = [k for k, (x, y) in enumerate(zip(na, nb)) if x != y]
        row = dict(window=r["window"], address=hex(r["address"]), size=r["size"], candidate=r["what"],
                   source=r["source"], source_offset=r["offset"], target_sha256=digest(tg), source_sha256=digest(src),
                   instructions=[len(A), len(B)], bytes_covered=[sum(i.size for i in A), sum(i.size for i in B)],
                   raw_differing_bytes=sum(x != y for x, y in zip(tg, src)),
                   normalized_sequence_equal=na == nb, normalized_multiset_equal=ca == cb,
                   only_in_target=sorted((ca - cb).elements()), only_in_source=sorted((cb - ca).elements()),
                   positions_out_of_order=len(moved))
        out.append(row)
        log.append("%s %s %d B: %d/%d instructions, raw differing bytes %d, normalized sequence equal %s, multiset equal %s, %d positions differ" % (
            r["window"], row["address"], r["size"], len(A), len(B), row["raw_differing_bytes"], row["normalized_sequence_equal"],
            row["normalized_multiset_equal"], len(moved)))
        log.append("  candidate: " + r["what"])
        if row["only_in_target"] or row["only_in_source"]:
            log.append("  only in target: %s | only in candidate: %s" % (row["only_in_target"], row["only_in_source"]))
        for k in moved[:12]:
            log.append("  +%#x target %-40s candidate %s" % (sum(i.size for i in A[:k]), na[k], nb[k]))
    return json.dumps(dict(target=SHA, rows=out), indent=1) + NL, NL.join(log) + NL


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extract", type=Path)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    if a.extract:
        return extract(a.extract)
    rec, log = render()
    for path, text in ((HERE / "records.json", rec), (HERE / "offline.log", log)):
        if a.write:
            path.write_text(text)
        else:
            assert path.read_text() == text, path.name + " differs from a fresh run"
    sys.stdout.write(log)


if __name__ == "__main__":
    main()
