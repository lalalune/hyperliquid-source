"""Compare four uncompared 10-byte node 115 functions with a rustc 1.95.0 drop_in_place::<Result<(), io::Error>> body.

build OBJECT   extract the body and its relocation from the ET_REL object made by build.sh
verify         recheck bodies.bin, records.json and the window shard against the authenticated node
"""
import hashlib, io, json, struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.append(str(ROOT / "tools"))
from packet_files import packet_row  # noqa: E402
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/byte-windows/dep-rust-core-dtor-guard-result-drop.json"
SYMBOL = "drop_in_place$LT$core..result..Result$LT$$LP$$RP$$C$std..io..error..Error$GT$$GT$"
CALLEE = "drop_in_place$LT$std..io..error..Error$GT$"
GUARD = "abort_on_dtor_unwind"
STARTS = [0x16F4800, 0x26B57C0, 0x2E94E60, 0x3F42D30]
LABEL = ("core::ptr::drop_in_place::<Result<(), std::io::Error>> (argument promoted to the value), "
         "called only from the std thread_local DtorUnwindGuard::drop copy at the caller")
sha = lambda b: hashlib.sha256(b).hexdigest()


def text():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(data) == TARGET
    t = ELFFile(io.BytesIO(data)).get_section_by_name(".text")
    base, off, size = t["sh_addr"], t["sh_offset"], t["sh_size"]
    return base, data[off:off + size]


def build(obj):
    elf = ELFFile(open(obj, "rb"))
    syms = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and SYMBOL in s.name]
    assert len(syms) == 1 and syms[0]["st_size"] == 10, [(s.name, s["st_size"]) for s in syms]
    s = syms[0]
    sec = elf.get_section(s["st_shndx"])
    body = sec.data()[s["st_value"]:s["st_value"] + s["st_size"]]
    rela = elf.get_section_by_name(".rela" + sec.name)
    symtab = elf.get_section(rela["sh_link"])
    relocs = []
    for r in rela.iter_relocations():
        name = symtab.get_symbol(r["r_info_sym"]).name or elf.get_section(symtab.get_symbol(r["r_info_sym"])["st_shndx"]).name
        relocs.append(dict(offset=r["r_offset"] - s["st_value"], width=4, kind=r["r_info_type"], addend=r["r_addend"], symbol=name))
    assert [(x["offset"], x["kind"]) for x in relocs] == [(5, 4)] and CALLEE in relocs[0]["symbol"], relocs
    (HERE / "bodies.bin").write_bytes(body)
    base, code = text()
    records = []
    for a in STARTS:
        t = code[a - base:a - base + 10]
        records.append(dict(start=a, end=a + 10, label=LABEL, harness_symbol=s.name, source_offset=0,
                            source_body_sha256=sha(body), target_body_sha256=sha(t), relocations=relocs))
    (HERE / "records.json").write_text(json.dumps(dict(target_sha256=TARGET, bodies_sha256=sha(body), records=records), indent=1) + chr(10))


def windows():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    out = []
    for p in ["research/byte-windows.json"] + reg["shards"]:
        out += [w for w in json.loads((ROOT / p).read_text()).get("windows", []) if w.get("target") == "node115"]
    return out


def verify():
    base, code = text()
    rd = lambda a, n: code[a - base:a - base + n]
    body = (HERE / "bodies.bin").read_bytes()
    top = json.loads((HERE / "records.json").read_text())
    assert top["target_sha256"] == TARGET and top["bodies_sha256"] == sha(body) and len(body) == 10
    ws = windows()
    by_start = {w["start"]: w for w in ws}
    shard = {w["start"]: w for w in json.loads((ROOT / SHARD).read_text())["windows"]}
    assert sorted(shard) == STARTS == [r["start"] for r in top["records"]]
    calls = {}
    for i in range(len(code) - 5):
        if code[i] == 0xE8:
            d = base + i + 5 + struct.unpack_from("<i", code, i + 1)[0]
            if d in shard:
                calls.setdefault(d, []).append(base + i)
    for i, r in enumerate(top["records"]):
        a = r["start"]
        target = rd(a, 10)
        mask = set(range(5, 9))
        diff = {j for j in range(10) if body[j] != target[j]}
        assert not diff - mask and sha(target) == r["target_body_sha256"], sorted(diff - mask)
        for j in set(range(10)) - mask:
            bad = bytearray(body); bad[j] ^= 1
            assert bad[j] != target[j]
        dest = a + 9 + struct.unpack("<i", target[5:9])[0]
        callee = by_start[dest]
        assert CALLEE in callee["label"], callee["label"]
        callers = calls.get(a, [])
        owners = [w for w in ws if w["start"] <= callers[0] < w["end"]] if len(callers) == 1 else []
        assert len(owners) == 1 and GUARD in owners[0]["label"], (hex(a), [hex(c) for c in callers])
        w = packet_row(shard[a], HERE.name)  # as this packet registered it
        assert w["end"] == a + 10 and w["source"]["body_sha256"] == sha(body) and w["target_body_sha256"] == sha(target)
        assert w["relocations"]["pointer"] == ["records", i, "relocations"]
        print(f"{hex(a)} 10 B raw-equal {10 - len(diff)}/10, non-relocation 6/6, one-bit controls rejected 6;"
              f" jne -> {hex(dest)} ({callee[chr(105) + chr(100)]}); sole call from {hex(callers[0])} in {owners[0][chr(105) + chr(100)]}")
    print(len(STARTS), "windows,", 10 * len(STARTS), "bytes, relocation-qualified")


if __name__ == "__main__":
    build(sys.argv[2]) if sys.argv[1:2] == ["build"] else verify()
