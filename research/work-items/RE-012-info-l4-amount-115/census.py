"""RE-012 #3921. L4 named order amount fields."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FLAGS = HERE.parent/"RE-012-info-l4-flags-115"
m = runpy.run_path(str(FLAGS/"census.py"))
q, sha, base, relocs, require, register = (m[k] for k in ("q", "sha", "base", "relocs", "require", "register"))
VA, CALLER = 0x260f230, 0x25ddab0
WRITE = ("3str9write_str", 4, 0x25e8750)
FREE = ("_rjem_sdallocx", 9, 0x64df4a0)
PLAN = [WRITE, ("13format_amount", 9, 0x64e5bd8), WRITE, FREE, FREE, ("_Unwind_Resume", 4, 0x63f0a50)]
SITES = [(0x300, 0x25ddd55, 128, "triggerPx"), (0x3cd, 0x25dde22, 136, "origSz")]
WINDOW_PREFIX = "node115-info-l4-amount-"


def census(build):
    node = q["Image"](q["NODE"])
    funcs = m["functions"](build/"amount", 5)
    candidates = [pair for name, pairs in funcs.items() if "order..Order$u20$as" in name
                  for pair in pairs if pair[1].data_size == 1157]
    require(len(candidates) == 2, "two callers")
    writers = []
    for obj, caller in candidates:
        refs = {o: (k, name, bias, sym) for o, k, name, bias, sym in relocs(obj, caller.name)}
        names = {refs[off+1][1] for off, *_ in SITES}
        name, = names
        (o, s), = funcs[name.removeprefix(".text.")]
        require(s.data_size == 215 and "SerializeStruct$GT$15serialize_field" in name, "writer")
        writers.append((s.data()[17], o, s, caller, refs))
    (tag, obj, sec, caller, refs), (other, _, direct, _, _) = sorted(writers, key=lambda x: x[0])
    raw = sec.data()
    require((tag, other) == (11, 27) and
            [i for i, (x, y) in enumerate(zip(raw, direct.data(), strict=True)) if x != y] == [17], "mode byte")
    r = base["compare"](node, obj, sec, VA, (215, sec.name, PLAN))
    r["exceptions"] = m["t"]["prev"]["old"]["dex"]["exact_frame"](node, obj, sec, VA)
    fields = r.pop("fields")
    require(fields[0]["symbol"] == fields[2]["symbol"], "string writer")
    calls = [i.address for i in node.instructions(CALLER) if i.mnemonic == "call" and i.op_str == hex(VA)]
    require(calls == [s[1] for s in SITES] and len(node.code(CALLER)) == 1142, "native calls")
    sites = []
    for off, pc, field, key in SITES:
        k, _, bias, sym = refs[off-17]
        code = bytearray(caller.data()[off-29:off+5])
        target = node.code(CALLER)[pc-CALLER-29:pc-CALLER+5]
        addr = pc-13+struct.unpack_from("<i", target, 12)[0]
        literal = obj.get_section(sym["st_shndx"]).data()
        require((k, bias, sym["st_value"]) == (2, -4, 0) and
                literal == key.encode() == node.read(addr, len(key), ".rodata"), "key")
        require(code[5] == field and code[22] == len(key) and code[12:16] == code[30:] == bytes(4)
                and refs[off+1][:3] == (4, sec.name, -4), "arguments")
        struct.pack_into("<i", code, 12, addr-(pc-13))
        struct.pack_into("<i", code, 30, VA-pc-5)
        require(code == target, "site")
        sites.append(dict(pc=hex(pc), key=key, offset=field, data=hex(addr), setup=target.hex()))
    dyn = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn").data()
    slots = sorted((a, k, v) for a, k, v in struct.iter_unpack("<QQq", dyn) if a in (0x64e5bd8, 0x64df4a0))
    require(slots == [(0x64df4a0, 8, 0x635de30), (0x64e5bd8, 8, 0x44a61d0)], "GOT")
    mask = {f["offset"]+j for f in fields for j in range(4)}
    spans = sorted(a for a, fs in node.frames.items() if len(fs)==1 and fs[0]["end"]-a==215)
    hits = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                     enumerate(zip(raw, node.code(a), strict=True)))]
    for i in set(range(215))-mask:
        bad = bytearray(raw)
        bad[i] ^= 1
        require(base["place"](VA, bad, fields) != node.code(VA), "mutation")
    r.update(start=VA, end=VA+215, source_offset=0, source_body_sha256=r.pop("raw_sha256"),
             sites=sites, slots=slots, relocations=fields, candidates=spans, matches=hits,
             direct=direct.data().hex(), caller_hash=sha(caller.data()))
    inputs = [HERE/"build.sh", FLAGS/"census.py", m["PREV"]/"census.json",
              HERE.parent/"RE-012-info-amount-chain-115/amount.rs"]
    report = dict(target_sha256=q["SHA"], records=[r],
                  inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs})
    print(len(spans), "FDEs, hits", [hex(a) for a in hits], "opposite writer differs at +17")
    return (json.dumps(report, indent=2, sort_keys=True)+"\n").encode(), raw


def build_delta(records, bodies_sha, census_sha):
    r, = records
    require(r["matches"] == [VA] and r["source_body_sha256"] == bodies_sha, "registration")
    path = HERE.relative_to(ROOT).as_posix()
    source, evidence = path+"/bodies.bin", path+"/census.json"
    row = dict(id=WINDOW_PREFIX+format(VA, "x"), component="info-api", dependency="vendored-crates",
               target="node115", start=VA, end=r["end"], evidence=evidence,
               label="L4 named MessagePack order amount fields",
               source_kind="rmp-serde 1.3.0 via the independent L4 order projection",
               boundary_basis="Whole #115 FDE, two direct calls, full Rust STT_FUNC, CIE and CFI",
               target_body_sha256=r["target_sha256"],
               source=dict(path=source, encoding="binary", offset=0, body_sha256=bodies_sha),
               relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[row], evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    delta = build_delta(json.loads(report)["records"], sha(bodies), sha(report))
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "drift "+name)
        print(name, sha(data))
    if args.register:
        register(delta)
