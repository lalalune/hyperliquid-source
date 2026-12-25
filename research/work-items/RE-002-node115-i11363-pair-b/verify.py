"""Offline RE-002 #11363. Run at the repository root with Python 3.11+."""
import hashlib
import json
import lzma
import mmap
import os
import re
import subprocess
import tarfile
import tempfile
import tomllib
from pathlib import Path
from struct import iter_unpack, pack, unpack_from

HERE = Path(__file__).resolve().parent
WORK = Path("work/i11363-pair-b").resolve()
H1 = HERE.parent / "RE-002-i3929-hyper-itoa-census"
AUDIT = HERE.parent / "RE-002-node115-data-objects"
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLE, TWIN, N = 0x61ac0b, 0x486995, 2700
START, END, FIELD = 0x2e5ef30, 0x2e61e64, 0x2e5f7a6
LO, HI = 0x2e5f754, 0x2e5f7eb
report = {"task": HERE.name, "target": str(NODE), "sha256": SHA, "inputs": {}}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, what):
    if not ok:
        raise ValueError(what)


def read(path):
    data = path.read_bytes()
    report["inputs"][path.name] = sha(data)
    return data


def sections(data):
    check(data[:6] == b"\x7fELF\x02\x01" and data[18:20] == b">\0", "ELF64 LE x86-64")
    off, = unpack_from("<Q", data, 40)
    stride, count, names = unpack_from("<HHH", data, 58)
    rows = [unpack_from("<IIQQQQIIQQ", data, off+i*stride) for i in range(count)]
    strings = rows[names][4]
    return {data[strings+r[0]:data.find(b"\0", strings+r[0])].decode(): r for r in rows}


def build():
    lock = tomllib.loads(read(H1/"harness-h1/Cargo.lock").decode())
    cache = Path(os.environ.get("CARGO_HOME", Path.home()/".cargo"))/"registry/cache"
    for name, version, member in [("http", "0.2.12", "src/status.rs"),
                                  ("hyper", "0.14.29", "src/proto/h1/role.rs")]:
        key = name + "-" + version
        pkg, = [p for p in lock["package"] if (p["name"], p["version"]) == (name, version)]
        archive = next(cache.glob("*/"+key+".crate"))
        check(sha(read(archive)) == pkg["checksum"], key)
        with tarfile.open(archive) as tar:
            src = tar.extractfile(key+"/"+member).read()
            report["inputs"][key+"/"+member] = sha(src)
            if name == "http":
                status = src
                (WORK/"LICENSE-http-MIT").write_bytes(tar.extractfile(key+"/LICENSE-MIT").read())
            else:
                check(b"extend(dst, msg.head.subject.as_str().as_bytes());" in src, "Hyper use")
    cmd = ["rustup", "run", "1.95.0", "rustc", "--edition=2018", "--crate-type=lib",
           "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "codegen-units=1",
           "--emit=obj", "probe.rs", "-o", "probe.o"]
    builds = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=WORK) as tmp:
            (Path(tmp)/"probe.rs").write_bytes(read(HERE/"probe.rs"))
            (Path(tmp)/"status.rs").write_bytes(status)
            subprocess.run(cmd, cwd=tmp, check=True)
            builds.append((Path(tmp)/"probe.o").read_bytes())
    obj, other = builds
    check(obj == other, "two independent builds")
    sec = sections(obj)
    # Resolve the wrapper's PC32 relocation to a section symbol, without a content search.
    rela = sec[".rela.text.digits"]
    symtab = sec[".symtab"]
    site, info, add = unpack_from("<QQq", obj, rela[4])
    _, kind, _, idx, value, _ = unpack_from("<IBBHQQ", obj, symtab[4]+(info >> 32)*24)
    check(len(sec) == unpack_from("<H", obj, 60)[0], "ambiguous section names")
    name, row = list(sec.items())[idx]
    check((site, info & 0xffffffff, add, kind, value) == (0x16, 2, -4, 3, 0), "probe PC32")
    check(name.startswith(".rodata.") and (row[1], row[2], row[5]) == (1, 2, N), "section")
    check(not any(s[1] in (4, 9) and s[7] == idx for s in sec.values()), "relocated input")
    off, length = sec[".text.digits"][4:6]
    check(obj[off+site-3:off+site+4] == bytes.fromhex("488d0500000000"), "wrapper LEA")
    report["build"] = dict(command=cmd, object_sha256=list(map(sha, builds)),
                           wrapper_hex=obj[off:off+length].hex(), pc32=[site, add],
                           section=name, section_index=idx, offset=row[4], size=row[5])
    return obj[row[4]:row[4]+N]


def baseline():
    index = json.loads(Path("research/data-windows.json").read_bytes())
    check(index["targets"]["node115"]["sha256"] == SHA, "registry target")
    hits = []
    for path in [None, *index["shards"]]:
        shard = json.loads(Path(path).read_bytes()) if path else index
        for w in shard["data_windows"]:
            a, b = w["address"], w["address"]+w["size"]
            if w["target"] == "node115" and any(a < t+N and t < b for t in (TABLE, TWIN)):
                hits.append([w["id"], hex(a), b-a, w["target_body_sha256"]])
    check([x[:3] for x in hits] == [["node115-decoder-literal-486995", hex(TWIN), N]], "overlap")
    rows = []
    for file in ["objects.tsv.xz", "equal-ranges.tsv.xz"]:
        for line in lzma.decompress(read(AUDIT/file)).decode().splitlines():
            addr, size, *_ = line.split("\t")
            a = int(addr, 16)
            if a < TABLE+N and TABLE < a+int(size):
                rows.append([file, line])
    check(rows == [["objects.tsv.xz", "61ac0b\t2700\ttext, referenced\t0\tvendored-crates"]], "audit")
    report["baseline"] = dict(registry_overlaps=hits, audit_overlaps=rows)


def consumer(node, sec):
    hdr = sec[".eh_frame_hdr"][4]
    check(node[hdr:hdr+4] == bytes.fromhex("011b033b"), "EH encodings")
    count, = unpack_from("<I", node, hdr+8)
    fde, = [hdr+b for a,b in iter_unpack("<ii", node[hdr+12:hdr+12+8*count]) if hdr+a == START]
    size, back, delta, extent = unpack_from("<IIiI", node, fde)
    cie = fde+4-back
    check((fde, cie, fde+8+delta, extent) == (0x11b4084, 0x103d604, START, END-START), "FDE")
    check(node[cie+8:cie+19] == b"\x01zPLR\x00\x01\x78\x10\x07\x9b" and
          node[cie+23:cie+25] == b"\x1b\x1b", "CIE pcrel sdata4")
    body = node[START-4096:END-4096]
    index = json.loads(Path("research/byte-windows.json").read_bytes())
    w, = [w for w in index["windows"] if w["start"] == START and w["target"] == "node115"]
    census = json.loads(read(H1/"census.json"))
    rec = census["records"][6]
    src = w["source"]
    old = read(H1/"bodies.bin")[src["offset"]:src["offset"]+src["length"]]
    check(w["id"] == rec["id"] and w["end"] == END and census["target_sha256"] == SHA and
          len(old) == extent and sha(old) == src["body_sha256"] == rec["source_body_sha256"]
          and sha(body) == w["target_body_sha256"] == rec["target_body_sha256"], "registry bodies")
    rel = rec["relocations"]
    local = [r for r in rel if START+r["offset"] < HI and LO < START+r["offset"]+r["width"]]
    check(local == [dict(offset=FIELD-START, width=4, kind=2, addend=-4)], "local PC32")
    fields = {r["offset"]+k for r in rel for k in range(r["width"])}
    diff = [i for i,(x,y) in enumerate(zip(old,body)) if x != y]
    outside = [hex(START+i) for i in diff if i not in fields]
    check(len(outside) == 32 and len(body)-len(diff) == 11196, "retain caller mismatch")
    report["caller"] = dict(va=hex(START), end=hex(END), cie=hex(cie), fde=hex(fde),
        cie_hex=node[cie:cie+32].hex(), fde_hex=node[fde:fde+size+4].hex(), id=w["id"],
        target_sha256=sha(body), source_sha256=sha(old), symbol=rec["source_symbol"],
        raw_equal=extent-len(diff), size=extent, relocation_bytes=len(fields),
        nonrelocation_mismatch_VAs=outside, local_relocation=local[0])
    return old[LO-START:HI-START], body[LO-START:HI-START]


def replay(node, data):
    check(sha(node) == SHA, "target digest")
    sec = sections(node)
    for name in [".rodata", ".eh_frame_hdr", ".eh_frame", ".text"]:
        _, _, _, va, off, size, *_ = sec[name]
        check(va-off == (4096 if name == ".text" else 0), name)
        report[name] = [hex(va), hex(off), size]
    base, off, size = sec[".text"][3:6]
    pattern = rb"[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]"
    refs = []
    for m in re.compile(pattern).finditer(node, off, off+size-4):
        ins = m.start()
        dest = ins+base-off+7+unpack_from("<i", node, ins+3)[0]
        if TABLE <= dest < TABLE+N:
            refs.append([hex(ins+base-off), node[ins:ins+7].hex(), hex(dest)])
    check(len(refs) == 1 and refs[0][0] == hex(FIELD-3), "LEA scan")
    old, actual = consumer(node, sec)
    i = FIELD-LO
    check(old[i-3:i+4] == bytes.fromhex("488d0d00000000"), "Hyper unlinked field")
    def place(addr):
        return old[:i]+pack("<i", addr-4-FIELD)+old[i+4:]
    addr = FIELD+4+unpack_from("<i", actual, i)[0]
    def matches(dest, candidate):
        return place(dest) == actual and candidate == node[dest:dest+N]
    check(addr == TABLE and matches(TABLE, data), "placed status path and data")
    report["path"] = dict(lea_candidates=refs, start=hex(LO), end=hex(HI), field=hex(FIELD),
                          unlinked_hex=old.hex(), linked_hex=actual.hex(), placed_equal=len(actual))
    ro, _, length = sec[".rodata"][3:6]
    check(ro <= addr and addr+N <= ro+length, "rodata extent")
    for name in (".rela.dyn", ".rela.plt"):
        start, size = sec[name][4:6]
        check(all(not (addr-7 <= p < addr+N) for p,_,_ in
                  iter_unpack("<QQq", node[start:start+size])), name)
    observed = node[addr:addr+N]
    check(data == node[TWIN:TWIN+N], "twin must have the same contents")
    check(sha(data) == report["baseline"]["registry_overlaps"][0][3], "registered twin")
    for code in range(100, 1000):
        j = 3*(code-100)
        check(observed[j:j+3] == str(code).encode("ascii"), f"entry {code}")
    report["comparison"] = dict(start=hex(addr), end=hex(addr+N), bytes=N, raw_equal=N,
        masked=0, mismatches=[], compiled_sha256=sha(data), node_sha256=sha(observed),
        first=observed[:9].decode(), last=observed[-9:].decode(), decimal_entries=900)
    controls = {"twin_PC32": not matches(TWIN, data), "shifted_PC32": place(TABLE+1) != actual,
                "truncated": not matches(TABLE, data[:-1]), "shifted_data": not matches(TABLE, node[addr+1:addr+1+N])}
    for j in (0, N//2, N-1):
        changed = bytearray(data)
        changed[j] ^= 1
        controls[f"flip_{j}"] = not matches(TABLE, changed)
    check(all(controls.values()), "corruption accepted")
    report["rejected"] = controls


if __name__ == "__main__":
    WORK.mkdir(parents=True, exist_ok=True)
    os.environ["TMPDIR"] = str(WORK)
    baseline()
    data = build()
    with NODE.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as node:
        replay(node, data)
    (WORK/"digits.bin").write_bytes(data)
    print(json.dumps(report, sort_keys=True, indent=2))
