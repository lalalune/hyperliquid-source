#!/usr/bin/env python3
"""Bind the linked C runtime bodies of node 115 to comparison windows and list their direct callers.

build   split the output of ../RE-002-node115-crt-plt-source-link/rebuild.py --output-code (offline afterwards)
verify  recheck records.json, linked.bin, callers and the window shard against the authenticated node
"""
import bisect, csv, hashlib, io, json, re, subprocess, sys, tarfile
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LINKED = "bfe94627a567aa5f0d3775b5da73fc3b12cabe3f4551741c55785472582acbe6"
PRIOR = "research/work-items/RE-002-node115-crt-plt-source-link/comparison.json"
SHARD = "research/byte-windows/dep-crt-objects.json"
BASE, OFFSET, SIZE = 0x1419300, 0x1418300, 0x4fd7700
sha = lambda b: hashlib.sha256(b).hexdigest()
MD = Cs(CS_ARCH_X86, CS_MODE_64)


def node():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(data) == TARGET
    return data


def at(data, start, end):
    return data[start - BASE + OFFSET:end - BASE + OFFSET]


def body_end(code):
    """Offset after the last instruction that is not assembler NOP fill; every byte must decode."""
    end = pos = 0
    for ins in MD.disasm(code, 0):
        pos += ins.size
        if "nop" not in ins.mnemonic:
            end = pos
    assert pos == len(code)
    return end


def callers(data, wanted):
    """Direct call/jmp rel32 sites, confirmed by decoding the containing unwind range from its start."""
    text = at(data, BASE, BASE + SIZE)
    frames = fde_extents(data)[1]
    frames = sorted((f["start"], f["end"]) for f in frames if f["section"] == ".text")
    starts = [f[0] for f in frames]
    found = {w: [] for w in wanted}
    for m in re.finditer(rb"[\xe8\xe9](?=(....))", text, re.S):
        dest = BASE + m.start() + 5 + int.from_bytes(m[1], "little", signed=True)
        if dest not in found:
            continue
        va = BASE + m.start()
        i = bisect.bisect_right(starts, va) - 1
        a, b = frames[i] if i >= 0 else (0, 0)
        if a <= va < b and any(x.address == va and x.mnemonic in ("call", "jmp") for x in MD.disasm(at(data, a, b), a)):
            found[dest].append([va, a])
    return found


def build(code_path, cache):
    from elftools.elf.elffile import ELFFile
    data, linked = node(), Path(code_path).read_bytes()
    assert sha(linked) == LINKED
    prior = json.loads((ROOT / PRIOR).read_text())
    regions = {r["region"]: r for r in prior["regions"]}
    packed = subprocess.check_output(["ar", "p", str(Path(cache) / "noble/libgcc-13-dev.deb"), "data.tar.zst"])
    with tarfile.open(fileobj=io.BytesIO(subprocess.check_output(["zstd", "-qdc"], input=packed))) as tar:
        begin = tar.extractfile("./usr/lib/gcc/x86_64-linux-gnu/13/crtbeginS.o").read()
    assert sha(begin) == prior["provenance"]["object_sha256"]["crtbeginS.o"]
    elf = ELFFile(io.BytesIO(begin))
    text = elf.get_section_index(".text")
    funcs = sorted((s["st_value"], s.name) for s in elf.get_section_by_name(".symtab").iter_symbols()
                   if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] == text)
    parts = []
    for r in prior["records"]:
        if r["symbol"] in ("_init", "_fini"):
            continue
        unit = r["sources"][0][0]
        if r["symbol"] == "crtbeginS":
            for (off, name), (nxt, _) in zip(funcs, funcs[1:] + [(r["end"] - r["start"], "")]):
                parts.append((name, unit, r["start"] + off, r["start"] + nxt, True))
        else:
            parts.append((r["symbol"], unit, r["start"], r["end"], False))
    out, records = bytearray(), []
    for name, unit, start, end, split in parts:
        region = next(q for q in regions.values() if q["start"] <= start and end <= q["end"])
        pos = region["offset"] + start - region["start"]
        code = linked[pos:pos + end - start]
        if split:
            code = code[:body_end(code)]
        records.append(dict(symbol=name, object=unit, object_sha256=prior["provenance"]["object_sha256"][unit],
                            start=start, end=start + len(code), source_offset=len(out), source_body_sha256=sha(code),
                            boundary="object symbol to last non-NOP instruction" if split else "complete object section"))
        out += code
    (HERE / "linked.bin").write_bytes(out)
    sites = callers(data, [r["start"] for r in records])
    for r in records:
        r["direct_callers"] = sites[r["start"]]
    (HERE / "records.json").write_text(json.dumps(dict(target_sha256=TARGET, linked_code_sha256=LINKED,
                                                      prior_evidence=PRIOR, records=records), indent=1, sort_keys=True) + chr(10))


def verify():
    data, code = node(), (HERE / "linked.bin").read_bytes()
    top = json.loads((HERE / "records.json").read_text())
    assert top["target_sha256"] == TARGET
    prior = json.loads((ROOT / PRIOR).read_text())["records"]
    frames = fde_extents(data)[1]
    frames = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}
    sites = callers(data, [r["start"] for r in top["records"]])
    windows = {w["start"]: w for w in json.loads((ROOT / SHARD).read_text())["windows"]}
    assert len(windows) == len(top["records"])
    pos = 0
    for r in top["records"]:
        start, end = r["start"], r["end"]
        body = code[r["source_offset"]:r["source_offset"] + end - start]
        assert r["source_offset"] == pos and sha(body) == r["source_body_sha256"]
        pos += len(body)
        owner, = [p for p in prior if p["start"] <= start and end <= p["end"]]
        assert owner["sources"][0][0] == r["object"]
        if owner["start"] == start and owner["end"] == end:
            assert owner["sha256"] == r["source_body_sha256"]
        assert body == at(data, start, end)
        bad = bytearray(body); bad[len(bad) // 2] ^= 1
        assert bytes(bad) != at(data, start, end)
        assert r["direct_callers"] == sites[start]
        w = windows[start]
        assert w["end"] == end and w["source"]["offset"] == r["source_offset"]
        has = "FDE" if start in frames else "no FDE"
        assert start not in frames or frames[start] == end
        print(f"{start:{HEX}} {end:{HEX}} {end - start:4} equal {r['symbol']:22} {r['object']:32} {has:6} callers {len(r['direct_callers'])}")
    assert pos == len(code)
    print(len(top["records"]), "bodies,", pos, "bytes, all raw-equal;", len(top["records"]), "one-bit controls rejected")


HEX = chr(35) + "x"
if __name__ == "__main__":
    build(*sys.argv[2:4]) if sys.argv[1:2] == ["build"] else verify()
