#!/usr/bin/env python3
"""MIT. Offline #115 InfoRequest name tables. Never loads either ELF as code."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
W = ROOT / "work/i3921-pair-b"
B = P.parent / "RE-015-node115-info-api-identity-batch-9"
SRC = B / "harness/myinner/src/request.rs"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PC = 0x2ed5280
RELA = struct.Struct("<QQq")
RUST = ["rustc", "+1.95.0"]
FLAGS = "--edition=2021 --crate-type=lib -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 --emit=obj".split()
LINK = "-flavor gnu --threads=1 -pie -e info_name --gc-sections -T name.ld names.o -o names.elf".split()


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def sections(b):
    """Read only section headers. Preserve section index for ELF symbol references."""
    need(b[:6] == b'\x7fELF\x02\x01' and b[18:20] == b'>\0', "ELF64 LE x86-64")
    off, = struct.unpack_from("<Q", b, 40)
    stride, n, names = struct.unpack_from("<HHH", b, 58)
    rows = [struct.unpack_from("<IIQQQQ", b, off + stride*i) for i in range(n)]
    pos = rows[names][4]
    return {b[pos+k:b.find(b'\0', pos+k)].decode(): (va, start, size, i)
            for i, (k, _, _, va, start, size) in enumerate(rows)}


def blobs(b):
    return {name: b[start:start+size] for name, (_, start, size, _) in sections(b).items()}


def unique(data, key):
    pos = data.find(key)
    need(pos >= 0 and data.find(key, pos+1) < 0, "missing or ambiguous anchor")
    return pos


def frame(read, hdr):
    base = hdr[0]
    b = read(".eh_frame_hdr", base, hdr[2])
    need(b[:4] == bytes.fromhex("011b033b") and len(b) == 12+8*struct.unpack_from("<I", b, 8)[0], "header")
    (i, va), = [(i, base+y) for i, (x, y) in enumerate(struct.iter_unpack("<ii", b[12:])) if base+x == PC]
    raw = read(".eh_frame", va, 20)
    length, back, delta, size = struct.unpack_from("<IIiI", raw)
    cie = va+4-back
    c = read(".eh_frame", cie, 24)
    need(c == bytes.fromhex("1400000000000000017a5200017810011b0c070890010000"), "zR PC-relative sdata4")
    need((length, va+8+delta, size) == (16, PC, 46), "complete FDE")
    return dict(header_va=hex(base+12+i*8), header=b[12+i*8:20+i*8].hex(), fde_va=hex(va),
                fde=raw.hex(), cie_va=hex(cie), cie=c.hex(), start=hex(PC), end=hex(PC+size))


def build(tmp, ld, script, relative=False):
    s = SRC.read_text()
    payload = s[s.index("pub enum InfoRequest"):s.index("/// Rate-limit")]
    (tmp/"payload.rs").write_text(re.sub(r"^#\[derive.*\]\n", "", payload, flags=re.M))
    (tmp/"variants.rs").write_text(s[s.index("requests! {"):s.index("pub fn to_value")])
    (tmp/"names.rs").write_bytes((P/"names.rs").read_bytes())
    (tmp/"name.ld").write_text(script)
    subprocess.run(RUST+FLAGS+(["--cfg", "relative"] if relative else [])+["names.rs", "-o", "names.o"],
                   cwd=tmp, check=True)
    o = (tmp/"names.o").read_bytes()
    if relative:
        return o
    subprocess.run([ld]+LINK, cwd=tmp, check=True)
    return o, (tmp/"names.elf").read_bytes()


def compare(parts, actual):
    for key, raw in parts.items():
        need(raw == actual[key], "mismatch "+key)


def controls(parts, actual):
    counts = {}
    for key, step, field in [(".names", 1, 0), (".lengths", 8, 0), (".data.rel.ro", 8, 0),
                             (".rela.dyn", 24, 0), (".rela.dyn", 24, 8), (".rela.dyn", 24, 16),
                             (".text", 11, 26)]:
        count = 0
        for i in range(field, len(actual[key]), step):
            bad = bytearray(actual[key])
            bad[i] ^= 1
            try:
                compare(parts, {**actual, key: bad})
            except ValueError as e:
                need(str(e) == "mismatch "+key, "unexpected rejection")
                count += 1
            else:
                raise ValueError("accepted corruption")
        counts[f"{key} +{field} stride {step}"] = count
    return counts


def run(node):
    need(sha(node) == SHA, "wrong target")
    sec = sections(node)

    def read(name, addr, n):
        base, off, size, _ = sec[name]
        need(base <= addr and addr+n <= base+size, "section range "+name)
        return node[off+addr-base:off+addr-base+n]

    def full(name):
        return read(name, sec[name][0], sec[name][2])

    rec = dict(target=SHA, frame=frame(read, sec[".eh_frame_hdr"]), masks=[])
    # Independent of the two target displacements and every target RELA addend.
    names = sec[".rodata"][0]+unique(full(".rodata"), b"InfoRequest::FileSnapshotInfoRequest::WebData2")
    labels = re.findall(r"^    (\w+) \d+,$", SRC.read_text(), re.M)
    need(len(labels) == 55, "variant list")
    lengths = (names+sum(len("InfoRequest::"+x) for x in labels)+7) & ~7
    adjacent = struct.pack("<QQII", 0, 37, 433, 18)
    pointers = sec[".data.rel.ro"][0]+unique(full(".data.rel.ro"), bytes(55*8)+adjacent)
    script = f"""SECTIONS {{
  .names {names:#x} : {{ *(.rodata..Lanon.*) }}
  .lengths {lengths:#x} : {{ *(.rodata.*LENGTHS*) }}
  .text {PC:#x} : {{ *(.text.info_name) }}
  .data.rel.ro {pointers:#x} : {{ *(.data.rel.ro.*POINTERS*) }}
}}
"""
    ld = Path(subprocess.check_output(RUST+["--print", "sysroot"], text=True).strip()) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    print(P.name, SHA)
    print(subprocess.check_output(RUST+["--version"], text=True).strip())
    print(subprocess.check_output([ld, "-flavor", "gnu", "--version"], text=True).strip())
    with tempfile.TemporaryDirectory(dir=W) as d:
        a, b, c = [Path(d)/i for i in "abc"]
        for p in (a, b, c):
            p.mkdir()
        obj, elf = build(a, ld, script)
        need((obj, elf) == build(b, ld, script), "build drift")
        neg = blobs(build(c, ld, script, True))
    alt, = [v for k, v in neg.items() if k.startswith(".rodata.") and "POINTERS" in k]
    need((len(neg[".text.info_name"]), len(alt)) == (49, 220), "relative-table control")
    rec.update(script=script, obj_sha256=sha(obj), linked_sha256=sha(elf),
               inputs={str(f.relative_to(ROOT)):sha(f.read_bytes()) for f in (SRC, B/"records.json", B/"bodies.bin", P/"names.rs")},
               relative_control=dict(body=neg[".text.info_name"].hex(), table_bytes=len(alt)))
    print("two builds identical", sha(obj), sha(elf))
    print("rejected relative control: 49-byte accessor, 220-byte table")
    ob, linked = blobs(obj), blobs(elf)
    code = ob[".text.info_name"]
    row, = [x for x in json.loads((B/"records.json").read_bytes())["records"] if x["start"] == PC]
    off = row["source_offset"]
    need(code == (B/"bodies.bin").read_bytes()[off:off+46] and sha(code) == row["source_body_sha256"], "batch-9 code")
    need(sha(read(".text", PC, 46)) == row["target_sha256"], "batch-9 target")
    idx = {v[3]:k for k,v in sections(obj).items()}

    def relocs(key):
        for pos, info, add in RELA.iter_unpack(ob[key]):
            sym = (info >> 32)*24
            si, value = struct.unpack_from("<HQ", ob[".symtab"], sym+6)
            need(value == 0, "nonzero section symbol")
            yield pos, info & 0xffffffff, add, idx[si]

    (lenrel, ptrrel) = list(relocs(".rela.text.info_name"))
    need(lenrel[:3] == (26, 2, -4) and ptrrel[:3] == (37, 2, -4), "PC32 pair")
    need("LENGTHS" in lenrel[3] and "POINTERS" in ptrrel[3], "table roles")
    ptr = list(relocs(".rela"+ptrrel[3]))
    need(len(ptr) == 55 and ob[ptrrel[3]] == bytes(440), "object pointer array")
    rec.update(object_code=code.hex(), pc32=[lenrel, ptrrel], object_pointer_rela=ob[".rela"+ptrrel[3]].hex())
    dyn = full(".rela.dyn")
    hits = [i for i,(slot,_,_) in enumerate(RELA.iter_unpack(dyn)) if pointers <= slot < pointers+440]
    need(len(hits) == 55 and hits == list(range(hits[0], hits[0]+55)), "dynamic relocation coverage")
    va = {".names":names, ".lengths":lengths, ".data.rel.ro":pointers,
          ".rela.dyn":sec[".rela.dyn"][0]+24*hits[0], ".text":PC}
    parts = {k:linked[k] for k in va}
    need(list(map(len, parts.values())) == [1526, 440, 440, 1320, 46], "complete linked sections")
    target = {k:(".rodata" if k in (".names", ".lengths") else k) for k in va}
    actual = {k:read(target[k], va[k], len(v)) for k,v in parts.items()}
    compare(parts, actual)
    rec["controls_rejected"] = controls(parts, actual)
    rec["relocations"], rec["rows"] = [], []
    cursor = names
    for i,(slot,kind,add) in enumerate(RELA.iter_unpack(parts[".rela.dyn"])):
        pos, typ, bias, symbol = ptr[i]
        s = ob[symbol]
        need((pos,typ,bias) == (8*i,1,0) and s == ("InfoRequest::"+labels[i]).encode(), "R_X86_64_64 referent")
        need((slot,kind,add) == (pointers+8*i,8,cursor), "RELATIVE referent")
        n, = struct.unpack_from("<Q", parts[".lengths"], 8*i)
        need(len(s) == n and read(".rodata", add, n) == s, "slice")
        rec["relocations"].append(dict(offset=pos, kind=kind, width=8, addend=add))
        rec["rows"].append([i, hex(slot), hex(add), n, s.decode()])
        cursor += n
    for field, dest in ((26, lengths), (37, pointers)):
        ins = actual[".text"][field-3:field+4]
        need(ins[:3] == b"\x48\x8d\x0d" and PC+field+4+struct.unpack_from("<i", ins, 3)[0] == dest, "LEA")
        print(hex(PC+field-3), ins.hex(), "->", hex(dest))
    diff = [i for i,(x,y) in enumerate(zip(code, actual[".text"])) if x != y]
    rec.update(before_diff=diff, after_diff=[], raw_equal_data_bytes=sum(map(len,parts.values()))-46)
    print("text", 46-len(diff), "-> 46/46; RELATIVE 55/55; controls", rec["controls_rejected"])
    return rec, parts, target, va, sec


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--audit", action="store_true")
    opts = parser.parse_args()
    W.mkdir(parents=True, exist_ok=True)
    with NODE.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as node:
        rec, parts, target, va, sec = run(node)
    base = str(P.relative_to(ROOT))
    rows, raw = [], b""
    rec["ranges"] = []
    for k,v in parts.items():
        addr = va[k]
        start, off = sec[target[k]][:2]
        print(k, hex(addr), len(v), sha(v))
        rec["ranges"].append(dict(section=k, va=hex(addr), file_offset=hex(off+addr-start),
                                  linked_offset=len(raw), bytes=len(v), sha256=sha(v)))
        if k not in (".text", ".data.rel.ro"):
            rows.append(dict(id=f"node115-info-name-{addr:x}", label="InfoRequest::name "+k,
                             target="node115", component="info-api", section=target[k], address=addr,
                             size=len(v), target_body_sha256=sha(v),
                             source=dict(path=base+"/linked.bin", encoding="binary", offset=len(raw),
                                         length=len(v), body_sha256=sha(v)),
                             source_kind="rustc 1.95.0 and rust-lld 22.1.2",
                             boundary_basis="Complete linked output section for 55 InfoRequest labels",
                             evidence=base+"/records.json",
                             relocations=None))
        raw += v
    if opts.audit:
        sys.path.insert(0, str(ROOT/"tools"))
        from byte_progress import compare_data
        with NODE.open("rb") as f:
            _, off, size, _ = sec[".rela.dyn"]
            f.seek(off)
            dynamic = {o:(t, a) for o,t,a in RELA.iter_unpack(f.read(size))}
            for r in rows:
                base_va, offset, _, _ = sec[r["section"]]
                f.seek(offset+r["address"]-base_va)
                i = r["source"]["offset"]
                result = compare_data(raw[i:i+r["size"]], f.read(r["size"]), [], dynamic, r["address"])
                need(result["raw_equal"], "candidate data")
            try:
                compare_data(parts[".data.rel.ro"], bytes(440), rec["relocations"], dynamic, va[".data.rel.ro"])
            except ValueError as e:
                need(str(e) == "No comparable non-relocation data bytes", "unexpected table rejection")
                print("excluded pointer array:", e)
            else:
                raise ValueError("recheck all-relocation eligibility")
        print("compare_data", len(rows), "raw-equal candidates", sum(r["size"] for r in rows), "bytes")
        reg = json.loads((ROOT/"research/data-windows.json").read_bytes())
        count = 0
        for path in ["research/data-windows.json"]+reg["shards"]:
            for r in json.loads((ROOT/path).read_bytes())["data_windows"]:
                count += 1
                need(all(r["address"]+r["size"] <= va[k] or va[k]+len(v) <= r["address"]
                         for k,v in parts.items() if k != ".text"), "overlap "+r["id"])
        print("data registry", count, "rows, zero overlaps")
    candidates = dict(schema_version=1, windows=[], data_windows=rows)
    for name, result in (("linked.bin",raw), ("records.json",rec), ("candidates.json",candidates)):
        data = result if isinstance(result,bytes) else (json.dumps(result,indent=2, sort_keys=True)+"\n").encode()
        if opts.record:
            (P/name).write_bytes(data)
        need((P/name).read_bytes() == data, "replay drift "+name)
    print("PASS: 3726/3726 raw data bytes, no masks")


if __name__ == "__main__":
    main()
