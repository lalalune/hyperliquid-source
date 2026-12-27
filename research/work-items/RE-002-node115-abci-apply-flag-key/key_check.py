"""Compare the uncompared 17-byte node 115 function 0x150bff0 with a rustc 1.95.0 LocalKey accessor of a const thread_local.

build OBJECT   extract the accessor body and its TPOFF32 relocation from the object made by build.sh
verify         recheck the body, the TLS offset, the callers and the window shard against the authenticated node
"""
import hashlib, io, json, struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.append(str(ROOT / "tools"))
from packet_files import packet_row  # noqa: E402
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/byte-windows/abci-apply-flag-key.json"
START, END = 0x150BFF0, 0x150C001
DEPTH_KEY = 0x150BFD0
TLS_OFFSET, DEPTH_OFFSET = -0x638, -0x640
WRAPPERS = [(0x2774590, 0x2774670, 0x2D23610), (0x56185E0, 0x56186C0, 0x5A04E40), (0x56186C0, 0x56187A0, 0x5A06600)]
LABEL = ("abci: LocalKey accessor (FnOnce::call_once of the thread_local inner closure) for a const one-byte flag at TP-0x638; "
         "set and cleared by the wrappers around the ABCI apply functions 0x2d23610, 0x5a04e40, 0x5a06600 (0x150bff0)")
sha = lambda b: hashlib.sha256(b).hexdigest()


def text():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(data) == TARGET
    t = ELFFile(io.BytesIO(data)).get_section_by_name(".text")
    return t["sh_addr"], data[t["sh_offset"]:t["sh_offset"] + t["sh_size"]]


def build(obj):
    elf = ELFFile(open(obj, "rb"))
    syms = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and "FnOnce9call_once" in s.name and s["st_size"] == END - START]
    assert len(syms) == 1, [s.name for s in syms]
    s = syms[0]
    sec = elf.get_section(s["st_shndx"])
    body = sec.data()[s["st_value"]:s["st_value"] + s["st_size"]]
    rela = elf.get_section_by_name(".rela" + sec.name)
    symtab = elf.get_section(rela["sh_link"])
    relocs = [dict(offset=r["r_offset"] - s["st_value"], width=4, kind=r["r_info_type"], addend=r["r_addend"],
                   symbol=symtab.get_symbol(r["r_info_sym"]).name) for r in rela.iter_relocations()]
    assert [(x["offset"], x["kind"]) for x in relocs] == [(12, 23)] and "RUST_STD_INTERNAL_VAL" in relocs[0]["symbol"], relocs
    (HERE / "bodies.bin").write_bytes(body)
    base, code = text()
    t = code[START - base:END - base]
    rec = dict(start=START, end=END, label=LABEL, harness_symbol=s.name, source_offset=0, source_body_sha256=sha(body),
               target_body_sha256=sha(t), relocations=relocs, tls_offset=TLS_OFFSET)
    (HERE / "records.json").write_text(json.dumps(dict(target_sha256=TARGET, bodies_sha256=sha(body), records=[rec]), indent=1) + chr(10))


def verify():
    base, code = text()
    rd = lambda a, n: code[a - base:a - base + n]
    body = (HERE / "bodies.bin").read_bytes()
    top = json.loads((HERE / "records.json").read_text())
    assert top["target_sha256"] == TARGET and top["bodies_sha256"] == sha(body)
    (r,) = top["records"]
    target = rd(START, END - START)
    mask = set(range(12, 16))
    diff = [j for j in range(len(body)) if body[j] != target[j]]
    assert len(body) == len(target) == 17 and not set(diff) - mask and sha(target) == r["target_body_sha256"], diff
    for j in set(range(17)) - mask:
        bad = bytearray(body); bad[j] ^= 1
        assert bad[j] != target[j]
    off = struct.unpack("<i", target[12:16])[0]
    depth = struct.unpack("<i", rd(DEPTH_KEY + 12, 4))[0]
    assert off == TLS_OFFSET and depth == DEPTH_OFFSET and rd(DEPTH_KEY, 12) == target[:12]
    print(f"{hex(START)} 17 B raw-equal {17 - len(diff)}/17, non-relocation 13/13, one-bit controls rejected 13; TPOFF32 value {off} (ABCI DEPTH key {hex(DEPTH_KEY)}: {depth})")
    calls = []
    for i in range(len(code) - 5):
        if code[i] == 0xE8 and base + i + 5 + struct.unpack_from("<i", code, i + 1)[0] == START:
            calls.append(base + i)
    imm = bytes.fromhex("49c7c7") + struct.pack("<i", TLS_OFFSET)
    seen = []
    for lo, hi, apply in WRAPPERS:
        mine = [c for c in calls if lo <= c < hi]
        body_w = rd(lo, hi - lo)
        applies = [lo + i for i in range(len(body_w) - 5) if body_w[i] == 0xE8 and lo + i + 5 + struct.unpack_from("<i", body_w, i + 1)[0] == apply]
        assert len(mine) == 2 and len(applies) == 1 and body_w.count(imm) == 1, (hex(lo), mine, applies)
        seen += mine
        print(f"wrapper {hex(lo)}-{hex(hi)}: mov r15,{TLS_OFFSET} once, calls {hex(START)} at {[hex(c) for c in mine]}, calls apply {hex(apply)} at {hex(applies[0])}")
    assert sorted(seen) == sorted(calls), [hex(c) for c in calls]
    print(len(calls), "direct calls, all inside the three wrappers")
    (w,) = json.loads((ROOT / SHARD).read_text())["windows"]
    w = packet_row(w, HERE.name)  # as this packet registered it
    assert (w["start"], w["end"]) == (START, END) and w["source"]["body_sha256"] == sha(body) and w["target_body_sha256"] == sha(target)
    assert w["component"] == "abci" and w["relocations"]["pointer"] == ["records", 0, "relocations"]


if __name__ == "__main__":
    build(sys.argv[2]) if sys.argv[1:2] == ["build"] else verify()
