#!/usr/bin/env python3
"""Node #115 0x36ac420, the compact order action body: byte, relocation, CFI and LSDA comparison.

--check    compare bodies.bin / records.json with the pinned node (default)
--rebuild  build the probe twice offline, compare with the node and with bodies.bin, run source controls
--extract  as --rebuild, but write bodies.bin and records.json
"""
import argparse, hashlib, json, os, shutil, struct, subprocess, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, ROW, ROW_END = 0x36AC420, 0x36ACB02, 0x3BE5340, 0x3BE572C
WIDTH = {2: 4, 4: 4, 9: 4, 41: 4, 42: 4}
DROP, DROP2 = 0x36DAE30, 0x42320D0
# relocation offset -> (part of the symbol the probe names, destination in the node)
DEST = {}
for o in (0x33, 0xAA, 0xF4, 0x11D, 0x1A1, 0x1C2, 0x2DE, 0x4D7, 0x5CC, 0x5E9):
    DEST[o] = ("drop_in_place", DROP)
DEST |= {0x17D: ("drop_in_place", DROP2), 0x2F1: ("decode_order", ROW), 0x349: ("grow_one", 0x64E60E0),
         0x494: ("_rjem_sdallocx", 0x64DF4A0), 0x4B7: ("_rjem_sdallocx", 0x64DF4A0), 0x509: ("try_allocate_in", 0x43BD780),
         0x610: ("grow_one", 0x64E6030), 0x630: ("_rjem_sdallocx", 0x64DF4A0), 0x672: ("handle_error", 0x64DF498),
         0x6AE: ("_rjem_sdallocx", 0x64DF4A0), 0x6D6: ("_rjem_sdallocx", 0x64DF4A0), 0x6DE: ("_Unwind_Resume", 0x63F0A50)}
sha = lambda b: hashlib.sha256(b).hexdigest()


def _strict_object_pairs_222_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Elf:
    def __init__(self, d):
        self.d = d
        shoff, = struct.unpack_from("<Q", d, 40)
        ent, num, strx = struct.unpack_from("<HHH", d, 58)
        self.s = [struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * ent) for i in range(num)]
        self.n = [self.cstr(self.s[strx][4] + s[0]) for s in self.s]

    def cstr(self, o):
        return self.d[o:self.d.index(b"\0", o)].decode()

    def sec(self, i):
        s = self.s[i]
        return b"" if s[1] == 8 else self.d[s[4]:s[4] + s[5]]

    def va(self, a, n):
        for s in self.s:
            if s[2] & 2 and s[1] != 8 and s[3] <= a and a + n <= s[3] + s[5]:
                return self.d[s[4] + a - s[3]:s[4] + a - s[3] + n]
        raise KeyError(hex(a))

    def syms(self):
        i = self.n.index(".symtab")
        st = self.s[self.s[i][6]][4]
        return [(self.cstr(st + n), t & 15, x, v, z) for n, t, _, x, v, z in struct.iter_unpack("<IBBHQQ", self.sec(i))]

    def rela(self, i, syms):
        j = self.n.index(".rela" + self.n[i]) if ".rela" + self.n[i] in self.n else None
        out = []
        for o, info, add in struct.iter_unpack("<QQq", self.sec(j)) if j is not None else ():
            n, t, x, v, _ = syms[info >> 32]
            out.append(dict(offset=o, kind=info & 0xFFFFFFFF, addend=add, symbol=n or self.n[x], section=x, value=v))
        return sorted(out, key=lambda r: r["offset"])


def uleb(b, o):
    r = s = 0
    while True:
        c = b[o]; o += 1; r |= (c & 127) << s; s += 7
        if c < 128:
            return r, o


def call_sites(b):
    """LSDA with omitted LPStart; rows of (start, length, landing pad, action)."""
    assert b[0] == 0xFF
    o = 2
    if b[1] != 0xFF:
        _, o = uleb(b, o)
    assert b[o] == 1
    n, o = uleb(b, o + 1)
    end, rows = o + n, []
    while o < end:
        row = []
        for _ in range(4):
            v, o = uleb(b, o); row.append(v)
        rows.append(row)
    return rows


def cfi(b):
    """CFA instructions of an FDE without the padding."""
    return b.rstrip(b"\0").hex()


def node_frame(e, start, end):
    i = e.n.index(".eh_frame_hdr"); h, hv = e.sec(i), e.s[i][3]
    assert h[:4] == b"\x01\x1b\x03\x3b"
    for k in range(struct.unpack_from("<I", h, 8)[0]):
        a, f = struct.unpack_from("<ii", h, 12 + 8 * k)
        if a + hv == start:
            break
    else:
        raise AssertionError("no FDE")
    fde = f + hv
    n, = struct.unpack("<I", e.va(fde, 4)); b = e.va(fde, n + 4)
    assert fde + 8 + struct.unpack_from("<i", b, 8)[0] == start and struct.unpack_from("<I", b, 12)[0] == end - start
    al, o = uleb(b, 16)
    lsda = None
    if al:
        lsda = call_sites(e.va(fde + o + struct.unpack_from("<i", b, o)[0], 256))
    return cfi(b[o + al:]), lsda


def object_function(e, name, size):
    syms = e.syms()
    hit = [s for s in syms if s[1] == 2 and name in s[0] and s[4] == size and s[3] == 0]
    if not hit:
        return None
    assert len(hit) == 1
    x = hit[0][2]
    body = e.sec(x); assert len(body) == size
    rel = e.rela(x, syms)
    i = e.n.index(".eh_frame"); eh = e.sec(i); er = {r["offset"]: r for r in e.rela(i, syms)}
    o, frame = 0, None
    while o < len(eh):
        n, c = struct.unpack_from("<II", eh, o)
        r = er.get(o + 8)
        if c and r and r["section"] == x:
            al, p = uleb(eh, o + 16)
            lsda = None
            if al:
                q = er[p]; lsda = call_sites(e.sec(q["section"])[q["value"] + q["addend"]:])
            frame = cfi(eh[p + al:o + 4 + n]), lsda
        o += n + 4
    return body, rel, frame


def differ(src, dst, rel):
    mask = {o for r in rel for o in range(r["offset"], r["offset"] + 4)}
    assert len(mask) == 4 * len(rel)
    return [i for i in range(len(src)) if i not in mask and src[i] != dst[i]], len(src) - len(mask)


def destinations(e, start, size, rel):
    b = e.va(start, size)
    return {r["offset"]: start + r["offset"] + 4 + struct.unpack_from("<i", b, r["offset"])[0] for r in rel}


def build(src, tmp, tag):
    home = tmp / "cargo-home"; home.mkdir(exist_ok=True)
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_INCREMENTAL="0", RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j4", "-q", "--release", "--offline", "--locked", "--manifest-path", str(src / "Cargo.toml"),
                    "-p", "app", "--bin", "app", "--target-dir", str(tmp / tag), "--", "-Csave-temps"], check=True, env=env)
    return [Elf(p.read_bytes()) for p in sorted((tmp / tag / "release/deps").glob("app-*.order-*.rcgu.o.rcgu.o"))]


def find(objs, name, size):
    hits = [h for h in (object_function(e, name, size) for e in objs) if h]
    assert len(hits) <= 1
    return hits[0] if hits else None


def compare(e, start, end, got):
    body, rel, frame = got
    assert all(r["kind"] in WIDTH for r in rel)
    bad, fixed = differ(body, e.va(start, end - start), rel)
    return bad, fixed, frame == node_frame(e, start, end)


CONTROLS = [  # source change -> the 1,762-byte body must not come out
    ("no payload with an unwinding drop", "wire_error/src/lib.rs", "V3(Box<dyn std::error::Error + Send + Sync>)", "V3"),
    ("priority limit one lower", "grouping/src/lib.rs", "p <= 100_000_000", "p <= 99_999_999"),
    ("another tag for a bad priority", "grouping/src/lib.rs", "Error::V181", "Error::V177"),
    ("trigger bits as a range test", "order/src/lib.rs", "match flag >> 2 & 15 { 4 | 5 | 6 | 7 => true, _ => false }", "(4..8).contains(&(flag >> 2 & 15))"),
    ("grouping in the unit of the body", "grouping/src/lib.rs", "pub fn grouping(", "#[inline]\npub fn grouping("),
]


def rebuild(e, write):
    with tempfile.TemporaryDirectory(prefix="i3912-order-") as td:
        tmp = Path(td); shutil.copytree(HERE / "probe", tmp / "probe", ignore=shutil.ignore_patterns("target"))
        first, second = (build(tmp / "probe", tmp, t) for t in ("a", "b"))
        got = find(first, "decode_body", END - START)
        assert got and got[0] == find(second, "decode_body", END - START)[0], "no body of the node's size, or builds differ"
        bad, fixed, frame = compare(e, START, END, got)
        assert not bad and frame, (bad[:8], frame)
        dest = destinations(e, START, END - START, got[1])
        assert set(dest) == set(DEST), sorted(map(hex, dest))
        for r in got[1]:
            part, to = DEST[r["offset"]]
            assert part in r["symbol"] and dest[r["offset"]] == to, r
        drops = {r["symbol"] for r in got[1] if DEST[r["offset"]][1] == DROP}, {r["symbol"] for r in got[1] if DEST[r["offset"]][1] == DROP2}
        assert len(drops[0]) == len(drops[1]) == 1 and drops[0] != drops[1]
        row = find(first, "decode_order", ROW_END - ROW)
        rbad, rfixed, rframe = compare(e, ROW, ROW_END, row)
        assert not rbad and rframe, "row decoder of the same build"
        rel = [dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"]) for r in got[1]]
        rec = dict(id="node115-i3912-compact-order-body-36ac420", start=START, end=END, length=END - START, source_offset=0,
                   source_body_sha256=sha(got[0]), target_body_sha256=sha(e.va(START, END - START)), fixed_bytes=fixed,
                   raw_equal_bytes=sum(a == b for a, b in zip(got[0], e.va(START, END - START))), cfi=got[2][0], call_sites=got[2][1],
                   relocations=rel, destinations=[dict(offset=hex(o), symbol=DEST[o][0], node=hex(v)) for o, v in sorted(dest.items())])
        if write:
            (HERE / "bodies.bin").write_bytes(got[0])
            (HERE / "records.json").write_text(json.dumps(dict(target="node115", target_sha256=SHA, records=[rec]), indent=1) + "\n")
        else:
            assert (HERE / "bodies.bin").read_bytes() == got[0]
            assert json.loads((HERE / "records.json").read_text())["records"] == [rec]
        print(f"REBUILD: two equal builds; 0x36ac420 {fixed}/{fixed} fixed bytes, {len(rel)} destinations, CFI and LSDA equal; "
              f"0x3be5340 of the same build {rfixed}/{rfixed} fixed bytes, CFI and LSDA equal")
        for what, path, old, new in CONTROLS:
            src = tmp / "mut"; shutil.rmtree(src, ignore_errors=True); shutil.copytree(tmp / "probe", src)
            text = (src / path).read_text(); assert text.count(old) >= 1
            (src / path).write_text(text.replace(old, new, 1))
            m = find(build(src, tmp, "m"), "decode_body", END - START)
            bad = compare(e, START, END, m)[0] if m else None
            assert m is None or bad, what
            print(f"  control: {what}: " + ("other size" if m is None else f"{len(bad)} bytes differ"))
            shutil.rmtree(tmp / "m")


def check(e):
    rec, = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_222_0134)["records"]
    src, dst = (HERE / "bodies.bin").read_bytes(), e.va(START, END - START)
    assert sha(src) == rec["source_body_sha256"] and sha(dst) == rec["target_body_sha256"] and len(src) == END - START
    rel = rec["relocations"]
    bad, fixed = differ(src, dst, rel); assert not bad and fixed == rec["fixed_bytes"]
    assert destinations(e, START, len(src), rel) == {o: v for o, (_, v) in DEST.items()}
    assert (rec["cfi"], rec["call_sites"]) == node_frame(e, START, END)
    mask = {o for r in rel for o in range(r["offset"], r["offset"] + 4)}
    for i in range(len(src)):
        if i not in mask:
            assert differ(src[:i] + bytes([src[i] ^ 1]) + src[i + 1:], dst, rel)[0] == [i]
    for k in range(len(rel)):
        assert differ(src, dst, rel[:k] + rel[k + 1:])[0]
    for d in (-1, 1):
        assert differ(src, e.va(START + d, len(src)), rel)[0]
    print(f"PASS: 0x36ac420, {len(src)} bytes, {rec['raw_equal_bytes']} raw equal, {fixed}/{fixed} equal outside {len(rel)} relocations, "
          f"destinations, CFI and {len(rec['call_sites'])} call-site rows equal; controls {fixed} flips, {len(rel)} relocation drops, 2 shifts")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    for f in ("check", "rebuild", "extract"):
        ap.add_argument("--" + f, action="store_true")
    a = ap.parse_args()
    data = NODE.read_bytes(); assert sha(data) == SHA
    elf = Elf(data)
    if a.rebuild or a.extract:
        rebuild(elf, a.extract)
    check(elf)
