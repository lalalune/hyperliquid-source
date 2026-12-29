#!/usr/bin/env python3
"""RE-002 #11391. Static Snappy source / node #115 comparison, from repo root."""
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import struct
import subprocess as sp
import tempfile

if not __debug__:
    raise SystemExit("Assertions required")
os.environ["LC_ALL"] = "C"
P = Path("research/work-items/RE-002-node115-i11391-pair-a")
W = Path("work/i11391-pair-a")
N = Path("artifacts/node/115/hl-node")
R = Path("src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1")
S = R / "snappy/snappy-sinksource.cc"
LLD = Path.home() / ".rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
LIB = Path("/usr/lib/libstdc++.so.6")
T, D, RO = 0x620dbe0, 0x64d9dc8, 0x980c00
ROOTS = ["_ZTVN6snappy15ByteArraySourceE", "_ZTVN6snappy22UncheckedByteArraySinkE"]
CC = "-O3 -fPIC -fcf-protection=full -ffunction-sections -fdata-sections -fstack-protector-strong -DNDEBUG=1".split()
ADJUST = ["-fno-caller-saves", "-fno-shrink-wrap-separate", "-fno-guess-branch-probability"]


def run(*cmd):
    return sp.check_output(cmd, text=True).strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def section(path, name, va=None, count=None):
    rows = [line.split("]", 1)[1].split() for line in run("readelf", "-WS", path).splitlines()
            if "]" in line and line.split("]", 1)[1].split()[:1] == [name]]
    [row] = rows
    start, pos, size = (int(x, 16) for x in row[2:5])
    offset = 0 if va is None else va - start
    length = size if count is None else count
    assert 0 <= offset <= offset + length <= size
    with path.open("rb") as f:
        f.seek(pos + offset)
        data = f.read(length)
    assert len(data) == length
    return start + offset, data


def relocs(path):
    slots, imports = {}, {}
    with sp.Popen(["readelf", "-Wr", path], stdout=sp.PIPE, text=True) as proc:
        for line in proc.stdout:
            if not re.match(r"^[0-9a-f]{16} ", line):
                continue
            off, info, kind, *rest = line.split()
            a = int(off, 16)
            if D <= a < D + 200:
                assert off not in slots
                slots[off] = [info, kind, *rest]
            if kind == "R_X86_64_JUMP_SLOT":
                imports[a] = rest[1]
        assert proc.wait() == 0
    return slots, imports


def registry():
    # Read only the selected records from the two native shards.
    rows = {}
    for path in sorted(Path("research/byte-windows").glob("dep-native-libraries-*.json")):
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            for hit in re.finditer(rb'"start":(\d+),"end":(\d+)', m):
                a, b = map(int, hit.groups())
                if not (T <= a < T + 358 or a == 0x620cb10):
                    continue
                i = m.rfind(b'{"id":', 0, hit.start())
                row, _ = json.JSONDecoder().raw_decode(m[i:i+8192].decode("utf-8", errors="replace"))
                assert row["target"] == "node115" and row["start"] == a and a not in rows
                s = row["source"]
                with open(s["path"], "rb") as old:
                    old.seek(s["offset"])
                    blob = old.read(s["length"])
                assert len(blob) == b-a and sha(blob) == s["body_sha256"] == row["target_body_sha256"]
                rows[a] = (row["id"], row["label"].split()[-1], blob)
    return rows


def target():
    with N.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as n:
        digest = sha(n)
        assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
        hdr = 0xb9ea40
        assert n[hdr:hdr+4] == bytes.fromhex("011b033b")
        assert n[0xca6ed8:0xca6ef0].hex() == "1400000000000000017a5200017810011b0c070890010000"
        rows = registry()
        frames = []
        for index in [133435, *range(133442, 133455)]:
            x, y = struct.unpack_from("<ii", n, hdr + 12 + index*8)
            a, p = hdr+x, hdr+y
            length, back, delta, size = struct.unpack_from("<IIiI", n, p)
            assert p+8+delta == a and p+4-back == (0x13d7108 if index == 133435 else 0xca6ed8)
            rid, symbol, prior = rows[a]
            assert prior == n[a-4096:a-4096+size]
            frames.append(dict(id=rid, va=hex(a), size=size, symbol=symbol, fde=hex(p),
                               raw_fde=n[p:p+4+length].hex(), body=prior.hex()))
        assert len(rows) == 14 and sum(r["size"] for r in frames[1:]) == 280
        slots, imports = relocs(N)
        assert len(slots) == 23
        edges = {}
        for a, prefix, want in [(0x620cb32,"488d05",D+80), (0x620cb5f,"488d05",D+136),
                                (0x620cb82,"e8",0x620dd10), (0x620cb8a,"e8",0x620dcc0),
                                (0x620dcf1,"e9",0x63f1a20), (0x620dd41,"e9",0x63f1a20)]:
            end = a + len(prefix)//2 + 4
            raw = n[a-4096:end-4096]
            assert raw.hex().startswith(prefix) and end+struct.unpack("<i",raw[-4:])[0] == want
            edges[hex(a)] = [raw.hex(), hex(want)]
        for a, name in [(0x63f0a60,"memcpy@GLIBC_2.14"), (0x63f0d80,"_ZdlPvm@CXXABI_1.3.9"),
                        (0x63f1a20,"_ZdlPv@GLIBCXX_3.4")]:
            stub = n[a-4096:a-4096+16]
            got = a+6+struct.unpack_from("<i", stub, 2)[0]
            assert stub[:2] == b"\xff%" and imports[got] == name
            edges[hex(a)] = [stub.hex(), hex(got), name]
    regions = [section(N, k, a, size) for k,a,size in
               [(".text",T,358), (".data.rel.ro",D,200), (".rodata",RO,130), (".rela.dyn",0x12e3b8,456)]]
    return dict(digest=digest, caller=frames[0], frames=frames[1:], xrefs=edges,
                relocs=slots, regions={hex(a): data.hex() for a,data in regions})


def differences(expected, actual):
    # Only the dynamic symbol index varies for external, versioned RTTI imports.
    def meaning(row):
        return row[1:] if row and row[1] == "R_X86_64_64" else row
    return sorted(k for k in expected.keys() | actual.keys() if meaning(expected.get(k)) != meaning(actual.get(k)))


def build(tmp, target, dialect="11", extra=(), adjust=3, icf="none", anchor=D):
    obj, pie = tmp/"snappy.o", tmp/"probe"
    flags = [f"-std=c++{dialect}", *CC, *ADJUST[:adjust], *extra]
    run("g++", *flags, "-I"+str(R/"snappy"), "-I"+str(R), "-c", S, "-o", obj)
    layout = tmp/"layout.ld"
    layout.write_text((P/"layout.ld").read_text(encoding="utf-8").replace(hex(D), hex(anchor)), encoding="utf-8")
    run(LLD, "-flavor", "gnu", "--threads=1", "-pie", "-T", layout, "--gc-sections",
        "--entry=0", "--icf="+icf, *("--undefined="+s for s in ROOTS), obj, LIB, "-o", pie)
    syms = {s:(int(a,16),int(n,16)) for a,n,kind,s in
            (line.split() for line in run("nm","-Sn","--defined-only",pie).splitlines()
             if len(line.split()) == 4)}
    text_va, text = section(pie, ".text")
    assert text_va == T
    slots, _ = relocs(pie)
    rela_va, rela = section(pie, ".rela.dyn")
    relative = rela[:24*sum(row[1]=="R_X86_64_RELATIVE" for row in slots.values())]
    assert all(info == 8 and D <= a < D+200 for a,info,_ in struct.iter_unpack("<QQq", relative))
    data_va, data = section(pie, ".data.rel.ro")
    bad, matched = {}, 0
    for r in target["frames"]:
        a, size = syms[r["symbol"]]
        body = text[a-T:a-T+size]
        assert len(body) == size
        if hex(a) == r["va"] and body.hex() == r["body"]:
            matched += size
        else:
            bad[r["va"]] = [hex(a), size, body.hex()]
    if "-fno-rtti" in flags:
        assert ".rodata" not in run("readelf", "-WS", pie)
        ro = b""
    else:
        ro_va, ro = section(pie, ".rodata")
        assert ro_va == RO
    return dict(flags=flags, icf=icf, object_sha256=sha(obj.read_bytes()), pie_sha256=sha(pie.read_bytes()),
                relatives=relative.hex(), rela_va=hex(rela_va), vtables=[hex(syms[s][0]) for s in ROOTS],
                bases=[hex(syms["_ZN6snappy"+n+"D2Ev"][0]) for n in ("6Source","4Sink")],
                text=text.hex(), rodata=ro.hex(), relro_va=hex(data_va), relro=data.hex(), relocs=slots,
                different_slots=differences(target["relocs"],slots), mismatches=bad,
                equal_frames=13-len(bad), equal_bytes=matched,
                delete=[s for s in run("nm","-u",obj).split() if s.startswith("_Zdl")])


def compare(t, b):
    return (b["relro_va"] == hex(D) and not differences(t["relocs"],b["relocs"])
            and [b[k] for k in ("text","relro","rodata","relatives")] == list(t["regions"].values()))


def controls(t, b):
    rejected = []
    for field, offset in [("text",0x620dcf2-T), ("relatives",0x12e488-0x12e3b8), ("relro",80)]:
        altered = bytearray.fromhex(b[field])
        altered[offset] ^= 1
        assert not compare(t, dict(b, **{field:altered.hex()}))
        rejected.append([field, offset, "xor 1"])
    key = f"{D:016x}"
    slots = dict(b["relocs"])
    slots[key] = [*slots[key][:-1], "18"]
    assert not compare(t, dict(b, relocs=slots))
    rejected.append([key, "external RTTI addend 0x10 -> 0x18"])
    return rejected


def main():
    W.mkdir(parents=True, exist_ok=True)
    t = target()
    inputs = {str(f):sha(f.read_bytes()) for f in [S,S.with_suffix(".h"),R/"build.rs",R/"snappy/COPYING"]}
    assert list(inputs.values())[:2] == ["52c609f0fa9bea1dbb5dd1151b2536ee849b3e1e7fdb1380de8b08c4c74b748f",
                                      "ba6308f8d64d670fbb068284096e2f4685e3919ed213a6de1a185aa3680203bb"]
    assert (P/"SNAPPY-LICENSE").read_bytes() == (R/"snappy/COPYING").read_bytes()
    cases = {"gcc16":dict(adjust=0), "caller":dict(adjust=1), "shrink":dict(adjust=2),
             "cpp11":{}, "cpp11_sized":dict(extra=["-fsized-deallocation"]),
             "cpp17":dict(dialect="17"), "cpp17_unsized":dict(dialect="17",extra=["-fno-sized-deallocation"]),
             "no_rtti_natural":dict(extra=["-fno-rtti"]),
             "no_rtti":dict(extra=["-fno-rtti"],anchor=D+80), "safe":dict(icf="safe"), "all":dict(icf="all")}
    with tempfile.TemporaryDirectory(dir=W) as directory:
        os.environ["TMPDIR"] = str(Path(directory).resolve())
        results = {k:build(Path(directory),t,**v) for k,v in cases.items()}
    good = results["cpp11"]
    for name in ["cpp11","cpp17_unsized","safe"]:
        b = results[name]
        assert b["equal_frames"] == 13 and not b["different_slots"]
        assert compare(t,b) and b["vtables"] == ["0x64d9e18","0x64d9e50"]
        assert b["bases"] == ["0x620dcb0","0x620dd00"]
    for name in ["cpp11_sized","cpp17"]:
        b = results[name]
        assert set(b["mismatches"]) == {"0x620dce0","0x620dd30"} and b["delete"] == ["_ZdlPvm"]
        for (_, (a, size, body)), obj_size in zip(b["mismatches"].items(), [24,16], strict=True):
            raw = bytes.fromhex(body)
            assert size == 27 and raw[16:23] == struct.pack("<BIBB",0xbe,obj_size,0x5b,0xe9)
            assert int(a,16)+size+struct.unpack("<i",raw[-4:])[0] == 0x63f0d80
    assert good["delete"] == ["_ZdlPv"] and results["all"]["bases"] == ["0x620dcb0"]*2
    assert results["all"]["different_slots"] == ["00000000064d9e60","00000000064d9e68"]
    assert good["object_sha256"] == results["cpp17_unsized"]["object_sha256"]
    assert results["cpp17"]["object_sha256"] == results["cpp11_sized"]["object_sha256"]
    assert results["no_rtti"]["text"] == good["text"] and len(results["no_rtti"]["different_slots"]) == 12
    assert results["no_rtti_natural"]["vtables"] == ["0x64d9dc8","0x64d9e00"]
    assert results["no_rtti_natural"]["object_sha256"] == results["no_rtti"]["object_sha256"]
    assert all(results[x]["object_sha256"] == good["object_sha256"] for x in ("safe", "all"))
    rejected = controls(t,good)
    candidate = bytes.fromhex(good["relro"] + good["relatives"])
    (W/"candidate.bin").write_bytes(candidate)
    # Store repeated source regions and unchanged relocation entries only once.
    for b in results.values():
        if b is good:
            continue
        for k in ("relro","text","rodata","relatives"):
            if b[k] == good[k]:
                b[k] = "same as cpp11"
        b["relocation_changes_from_cpp11"] = {k:b["relocs"].get(k) for k in b["different_slots"]}
        del b["relocs"]
    print(json.dumps(dict(target=t,inputs=inputs,rejected=rejected,candidate_sha256=sha(candidate),
          tools=[run("g++","--version").splitlines()[0],
          run(LLD,"-flavor","gnu","--version"),run("readelf","--version").splitlines()[0]],
          lld_sha256=sha(LLD.read_bytes()),provider_sha256=sha(LIB.read_bytes()),builds=results),indent=2))


if __name__ == "__main__":
    main()
