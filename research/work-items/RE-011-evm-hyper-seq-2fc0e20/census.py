"""Static comparison for RE-011 #3918, HyperEvm sequence visitor. MIT."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
base = runpy.run_path("research/work-items/RE-011-evm-hyper-drop-3030f20/census.py")
elf, old, frames, sha = (base[k] for k in ("elf", "old", "frames", "sha"))
WINDOW_PREFIX = "node115-evm-hyper-seq-"
START, END = 0x2fc0e20, 0x2fc1cfc
DIRECT = {
    0x2f7fe90, 0x4344f90, 0x3b6b4e0, 0x434aea0, 0x37ce890, 0x380cbd0,
    0x3b6dc60, 0x302b550, 0x3016d70, 0x3936850, 0x3b6b160, 0x3b6e170,
    0x3b719d0, 0x3b6faf0, 0x3b6da00, 0x30330f0, 0x392d9f0, 0x3032560,
    0x3b6aed0, 0x3005bb0, 0x4355cd0, 0x30291f0, 0x3030ef0,
}
SLOTS = {0x64df520: ("panic_const_add_overflow", 0x1681da0),
         0x64df4c0: ("panic_in_cleanup", 0x1680cab),
         0x64df4a0: ("_rjem_sdallocx", 0x635de30),
         0x64e1268: ("node115_base4time11unix_millis", 0x1567990)}
DATA = {0x6464500: 16, 0x64624d0: 32, 0x464984: 12, 0x6473f88: 24}


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    src, ev = prefix + "/bodies.bin", prefix + "/census.json"
    r, = records
    assert (r["start"], r["end"]) == (START, END)
    row = dict(id=WINDOW_PREFIX + f"{START:x}", component="evm", target="node115",
               label="HyperEvm byte sequence visitor (0x2fc0e20)", start=START, end=END,
               target_body_sha256=r["target_sha"], evidence=ev,
               source=dict(path=src, encoding="binary", offset=0, length=END-START,
                           body_sha256=r["source_body_sha256"]),
               source_kind="Rust 1.95.0 ThinLTO reconstruction",
               boundary_basis="Complete node115 FDE, decoded caller, CFI, LSDA and equal-length STT_FUNC",
               relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[row], evidence_sha256={src: bodies_sha, ev: census_sha})


def unwind(t, obj, section):
    frame = frames["unwind"](t, START, obj, section)
    eh, = [j for j, u in enumerate(obj.sections) if u.name == ".eh_frame"]
    x, = [x for x, (k, sym, add) in obj.relocs[eh].items()
          if k == 2 and sym["st_shndx"] == section and add == 0]
    program = obj.bytes(eh)
    cie = x-4-struct.unpack_from("<I", program, x-4)[0]
    size = 4+struct.unpack_from("<I", program, cie)[0]
    fde = int(frame["fde"], 16)
    addr = fde+4-int.from_bytes(t.read(fde+4, 4), "little")
    assert addr == 0x103d604 and size == 32 and 0 <= cie <= x-8-size
    target, built = t.read(addr, size), program[cie:cie+size]
    assert target[:19]+bytes(4)+target[23:] == built
    (off, (kind, sym, add)), = [(q-cie, r) for q, r in obj.relocs[eh].items() if cie <= q < cie+size]
    assert (off, kind, sym.name, add) == (19, 2, "DW.ref.rust_eh_personality", 0)
    slot = frames["rel"](t, addr+off)-4
    assert slot == 0x64efa28 and t.rel[slot] == 0x5cad7b0
    return dict(frame, cie=addr, native_cie=target.hex(), object_cie=built.hex(),
                personality_slot=slot, personality=t.rel[slot])


def helper(t, objects, obj, ref, dst):
    owner, (sec, pos, _) = old["resolve"](objects, obj, ref)
    choices = [f for f in owner.funcs if f[3:] == (sec, pos)]
    # A merged section can have aliases. Compare all bytes and relocation rows.
    assert choices and all(f[1:] == choices[0][1:] for f in choices)
    _, b, fields, _, _ = choices[0]
    raw = t.read(dst, t.fde[dst]-dst)
    assert len(b) == len(raw)
    mask = set()
    rows = []
    for x, k, sym, add in fields:
        assert k in (2, 4, 9) and add == -4 and 0 <= x <= len(b)-4 and b[x:x+4] == bytes(4)
        mask.update(range(x, x+4))
        rows.append([x, k, frames["rel"](t, dst+x), old["symbol_key"](owner, sym)])
    assert len(mask) == 4*len(rows)
    diff = [i for i, (u, v) in enumerate(zip(raw, b)) if u != v]
    residual = sorted(set(diff)-mask)
    assert len(residual) == (14 if dst in (0x3936850, 0x392d9f0) else 0)
    if residual:
        # The two observed reorderings remain unmasked differences.
        assert residual == [base_offset+j for base_offset in (67, 500) for j in (0, 1, 2, 3, 5, 6, 7)]
        for i in (67, 500):
            assert raw[i:i+8] == bytes.fromhex("4889dfb800000000")
            assert b[i:i+8] == bytes.fromhex("b8000000004889df")
    return dict(start=dst, length=len(b), source_sha=sha(b), target_sha=sha(raw),
                aliases=[f[0] for f in choices], fields=rows, raw_unequal=diff, residual=residual,
                negative_body=b.hex() if residual else None)


def data_check(t, objects, obj, refs):
    rows = []
    for addr, size in DATA.items():
        other, (sec, off, _) = old["resolve"](objects, obj, refs[addr])
        value = other.bytes(sec)[off:off+size]
        assert value == t.read(addr, size)
        rows.append(dict(address=addr, value=value.hex()))
        if addr == 0x464984:
            assert value == bytes.fromhex("1b60f6000000000000000000")
            continue
        q = 24 if addr == 0x64624d0 else 0
        kind, sub, add = other.relocs[sec][off+q]
        assert kind == 1
        dst = t.rel[addr+q]
        if q:
            assert dst == 0x5c4f180 and add == 0 and "Expected3fmt" in sub.name
            rows.append(helper(t, objects, other, sub, dst))
        else:
            expected = (b"struct HyperEvm with 15 elements" if addr == 0x6464500 else
                        b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core/src/de/value.rs")
            owner, (idx, pos, _) = old["resolve"](objects, other, sub, add)
            n = int.from_bytes(value[8:16], "little")
            assert owner.bytes(idx)[pos:pos+n] == t.read(dst, n) == expected
            rows.append(dict(address=dst, text=expected.decode()))
    return rows


def check_epoch(t, exe, name):
    with exe.open("rb") as stream:
        e = elf.ELFFile(stream)
        sym, = e.get_section_by_name(".symtab").get_symbol_by_name(name)
        sec = e.get_section(sym["st_shndx"])
        off = sym["st_value"] - sec["sh_addr"]
        body = sec.data()[off:off+sym["st_size"]]
    addr = 0x1567990
    assert len(body) == t.fde[addr]-addr == 168 and body == t.read(addr, 168)
    return dict(address=addr, name=name, raw=body.hex())


def measure(t, release):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    caller, call = 0x33b8530, 0x33b8bf1
    assert call+5 <= t.fde[caller] == 0x33bc7a7
    ins = list(md.disasm(t.read(caller, call+5-caller), caller))
    assert ins[-1].address == call and ins[-1].mnemonic == "call" and ins[-1].operands[0].imm == START
    assert t.fde[START] == END
    objects = [elf.Obj(p) for p in sorted((release/"deps").glob("alt_evm_decode_bin-*.rcgu.o.rcgu.o"))]
    tags = ("8HyperEvm", "Visitor9visit_seq", "SeqDeserializer", "Copied", "rmp_serde")
    (obj, fn), = [(o, f) for o in objects for f in o.funcs if all(k in f[0] for k in tags)
                 and "8HyperEvm" in f[0].split("Visitor9visit_seq")[0] and "5impls" not in f[0]]
    sym, body, fields, sec, pos = fn
    assert pos == 0 and obj.bytes(sec) == body
    raw = t.read(START, END-START)
    diff, mask = base["compare"](body, raw, fields)
    assert len(fields) == 68 and len(diff) == 243
    ops = list(md.disasm(raw, START))
    assert len(ops) == 682 and sum(i.size for i in ops) == len(body)
    ends = {i.address+i.size-START: i for i in ops}
    rows, refs = [], {}
    for x, kind, ref, add in fields:
        dst = frames["rel"](t, START+x)
        i = ends[x+4]
        if kind == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == dst
        else:
            assert "rip" in i.op_str and i.disp_size == 4 and i.address+i.size+i.disp == dst
            assert i.mnemonic in (("lea",) if kind == 2 else ("mov", "call"))
        assert kind == (2 if dst in DATA else 4 if dst in DIRECT | {0x63f0a50} else 9)
        name = old["symbol_key"](obj, ref)
        assert old["symbol_key"](obj, refs.setdefault(dst, ref)) == name
        rows.append(dict(offset=x, width=4, kind=kind, addend=add, target=dst,
                         instruction=i.address, object_symbol=name))
    assert set(refs) == DIRECT | set(DATA) | set(SLOTS) | {0x63f0a50, 0x64df508}
    indirect = [(i.address, i.op_str) for i in ops if i.mnemonic == "call" and
                i.address not in {r["instruction"] for r in rows}]
    assert indirect == [(0x2fc1529, "qword ptr [rax + 0x20]"), (0x2fc1a1d, "r12"),
                        (0x2fc1a34, "r12"), (0x2fc1a4b, "r12")]
    for slot, (tag, dst) in SLOTS.items():
        assert tag in refs[slot].name and t.rel[slot] == dst and dst in t.fde
    assert refs[0x64df508].name == "memcpy" and base["imported"](".rela.dyn", 6, 0x64df508, "memcpy")
    assert refs[0x63f0a50].name == "_Unwind_Resume" and t.read(0x63f0a50, 2) == b"\xff\x25"
    assert frames["rel"](t, 0x63f0a52) == 0x64ee178
    assert base["imported"](".rela.plt", 7, 0x64ee178, "_Unwind_Resume")
    epoch = check_epoch(t, release/"alt_evm_decode_bin", refs[0x64e1268].name)
    data = data_check(t, objects, obj, refs)
    helpers = [helper(t, objects, obj, refs[d], d) for d in sorted(DIRECT)]
    frame = unwind(t, obj, sec)
    for bad in [body[:-1], bytes([body[0]^1])+body[1:], t.read(START+1, len(raw))]:
        assert not frames["matches"](bad, raw, rows)
    for r in rows:
        assert not frames["matches"](body, raw, [u for u in rows if u != r])
    print(elf.SHA, "caller", hex(call), "->", hex(START), hex(END))
    print("bytes", len(body), "raw equal", len(body)-len(diff), "unmasked", len(body)-len(mask),
          "residual 0", sorted(Counter(k for _, k, _, _ in fields).items()))
    print("CFI", len(frame["cfi"])//2, "LSDA", len(frame["table"])//2, "epoch raw 168/168")
    print("direct helpers", len(helpers), "residuals",
          [(hex(h["start"]), len(h["residual"])) for h in helpers if h["residual"]])
    print("PASS opcode flip, truncation, shifted start and every single mask omission rejected")
    return body, dict(start=START, end=END, source_offset=0, caller=caller, call=call, symbol=sym,
                      target_sha=sha(raw), source_body_sha256=sha(body), raw_unequal=diff,
                      relocations=rows, indirect=indirect, slots=SLOTS, epoch=epoch,
                      constants=data, helpers=helpers, unwind=frame)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    body, record = measure(elf.Target(), args.out/"target/release")
    report = dict(target_sha256=elf.SHA, records=[record])
    for path, buf in [("bodies.bin", body), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE/path).write_bytes(buf)
        assert (HERE/path).read_bytes() == buf
        print(path, sha(buf))
