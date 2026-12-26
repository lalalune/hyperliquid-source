"""RE-001 #3906. Follow the two arms of the lock's L1Map drop on #115."""
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-lock-finalizers")
import compare as arc

INDEX, RING, TREE = 0x5a44620, 0x585c920, 0x52514e0
SLICE, PAIR, GUARD = 0x57d9b70, 0x57d9340, 0x51bf770
A = ("main..Parent", 0x57e26f0, None)
B = ("main..Parent", 0x51c4200, None)
ROW = ("main..Header$RP$$GT$", PAIR, None)
NEXT = ("10dying_next", 0x51e6650, None)
LABELS = {INDEX: "digest vector and L1Map", SLICE: "remaining ring slice", PAIR: "ring pair"}
FIELDS = {
    INDEX: {32: arc.FREE, 115: ("VecDeque", RING, None), 148: arc.FREE,
            177: ("IntoIter", TREE, None), 214: arc.FREE, 222: arc.RESUME},
    RING: {90: arc.FREE, 115: A, 174: A, 256: ROW, 267: arc.PANIC, 304: ROW,
           320: ("main..Header$RP$$u5d$", SLICE, None), 328: arc.RESUME,
           334: arc.PANIC, 340: arc.PANIC},
    SLICE: {24: arc.FREE, 46: A, 128: ROW, 141: arc.RESUME, 147: arc.PANIC},
    PAIR: {28: arc.FREE, 41: A},
    TREE: {21: NEXT, 40: arc.FREE, 102: B, 113: NEXT, 145: ("DropGuard", GUARD, None),
           153: arc.RESUME, 159: arc.PANIC},
    GUARD: {21: NEXT, 40: arc.FREE, 56: B, 67: NEXT},
}

# FDE and relocation checks adapted from the sibling lock-observers packet.
def metadata(img, pc):
    f = img.frames[pc]
    if f["lsda"]:
        return arc.unwind(img, pc)
    assert img.read(f["fde"]+16, 1) == b"\0"
    n, = struct.unpack("<I", img.read(f["fde"], 4))
    return img.read(f["fde"]+17, n-13), b""


def scan(src, target, va, seen):
    pc = seen[va]
    a, b = src.body(pc), target.body(va)
    assert src.functions[pc][1] == len(a) == len(b)
    for image, start in ((src, pc), (target, va)):
        text = arc.ELFFile(arc.BytesIO(image.data)).get_section_by_name(".text")
        assert text["sh_addr"] <= start < start+len(b) <= text["sh_addr"]+text["sh_size"]
    c, l = metadata(src, pc)
    tc, tl = metadata(target, va)
    assert l == tl and c.rstrip(b"\0") == tc.rstrip(b"\0")
    print(hex(va), hex(va+len(b)), hex(pc), src.functions[pc][0], arc.digest(a))
    print("FDE", hex(target.frames[va]["fde"]), "CFI target/source", tc.hex(), c.hex(), "LSDA", l.hex())
    mask, rels, bindings = set(), [], []
    assert set(FIELDS[va]) == {addr-pc for addr in src.fields if pc <= addr < pc+len(a)}
    for off, (tag, dest, ref) in FIELDS[va].items():
        kind, name, sym, add = src.fields[pc+off]
        value = arc.destination(a, pc, off)
        assert arc.destination(b, va, off) == dest and seen.setdefault(dest, value) == value
        if ref is not None:
            assert kind == 9 and add == -4 and src.slots[value] == sym and target.slots[dest] == ref
            assert sym in src.frames and ref in target.frames
        elif tag == "_Unwind_Resume":
            assert kind == 4 and add == -4
            for img, addr in ((src, value), (target, dest)):
                j = img.read(addr, 6)
                assert j[:2] == b"\xff\x25" and img.plt[arc.destination(j, addr, 2)] == tag
        else:
            assert kind == 4 and a[off-1] == (0xe9 if (va, off) == (PAIR, 41) else 0xe8) and value == sym+add+4
            assert value in src.frames and dest in target.frames
            name = name or src.functions[value][0]
        assert tag in name
        print("field", off, kind, add, name, hex(value), hex(dest), hex(ref) if ref else "-")
        rels.append(dict(offset=off, width=4, kind=kind, addend=add))
        bindings.append(dict(symbol=name, source=value, target=dest, relative_addend=ref))
        mask.update(range(off, off+4))

    def accepts(x):
        return (len(x) == len(a) and all(t == a[i] for i, t in enumerate(x) if i not in mask)
                and all(arc.destination(x, va, i) == row[1] for i, row in FIELDS[va].items()))

    assert accepts(b) and not accepts(b[1:]) and not accepts(b+b"\x00")
    for i in range(len(b)):
        bad = bytearray(b)
        bad[i] ^= 1
        assert not accepts(bad)
    raw = sum(x == y for x, y in zip(a, b))
    print("raw", raw, "of", len(a), "outside", len(a)-len(mask), "flips rejected", len(a))
    return a, dict(start=va, end=va+len(a), source_body_sha256=arc.digest(a),
                   target_body_sha256=arc.digest(b), raw_equal_bytes=raw,
                   unmasked_equal_bytes=len(a)-len(mask), relocations=rels, bindings=bindings)


EXPECTED_MAIN_RS_EXACT = ['// Layout from RE-008-node115-consensus-identity-batch-17, using the base L1Map.', 'use node115_base::l1_map::L1Map;', 'use std::{hint::black_box, ptr::drop_in_place};', '#[global_allocator]', 'static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', 'pub type Address = [u8; 20];', 'pub type Digest = [u8; 32];', 'pub struct Signature {', '    pub r: [u64; 4],', '    pub s: [u64; 4],', '    pub v: u8,', '}', 'pub struct TimeoutSignature {', '    pub round: u64,', '    pub signature: Signature,', '}', '', '#[repr(C)]', 'pub struct Qc {', '    pub signatures: L1Map<Address, Signature>,', '    pub rounds: [u64; 5],', '    pub block: Digest,', '}', '#[repr(C)]', 'pub struct Tc {', '    pub high_qc: Qc,', '    pub signatures: L1Map<Address, TimeoutSignature>,', '    pub round: u64,', '}', 'pub enum Parent {', '    Qc(Qc),', '    Tc { tc: Tc, extra: Option<Qc> },', '}', '#[repr(C)]', 'pub struct Header {', '    pub transactions: Vec<Digest>,', '    pub parent: Parent,', '    pub fixed: [u64; 13],', '}', '#[repr(C)]', 'pub struct Index {', '    pub keys: Vec<Digest>,', '    pub n: u64,', '    pub map: L1Map<Digest, Header>,', '    pub extra: [u64; 2],', '}', 'const _: () = {', '    assert!(size_of::<Header>() == 376);', '    assert!(size_of::<Index>() == 80);', '    assert!(std::mem::offset_of!(Index, map) == 32);', '    assert!(std::mem::offset_of!(Header, parent) == 24);', '    assert!(size_of::<(Digest, Header)>() == 408);', '};', 'fn main() {', '    #[cfg(iter)]', '    black_box(drop_in_place::<std::collections::btree_map::IntoIter<Digest, Header>> as *const ());', '    black_box(drop_in_place::<Index> as *const ());', '}']

def main_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_MAIN_RS_EXACT else 'main.rs'

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 pyelftools 0.33', 'rustc 1.95.0 (59807616e 2026-04-14)', 'caller 0x5a8e32b 488d7b18e8f062fbff 0x5a44620', 'Index without/with retained tree iterator [140, 226]', '0x5a44620 0x5a44702 0x2d2f0 _ZN4core3ptr32drop_in_place$LT$main..Index$GT$17h45c1031141ac7206E ef66f2ab797832740ca8b77a1002fcb44d929130e778ed103c95bfedd6cf5cef', 'FDE 0x13a4b40 CFI target/source 420e10420e18410e20440e7083048e038f0202840e20410e18420e10420e08460e70610e20410e18420e10420e08410e700000 420e10420e18410e20440e7083048e038f0202840e20410e18420e10420e08460e70610e20410e18420e10420e08410e700000 LSDA ffff01096e09bf0100776b0000', 'field 32 9 -4 _rjem_sdallocx 0xb7e88 0x64df4a0 0x635de30', 'field 115 4 -4 _ZN94_$LT$alloc..collections..vec_deque..VecDeque$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h617344be38db5292E 0x2d100 0x585c920 -', 'field 148 9 -4 _rjem_sdallocx 0xb7e88 0x64df4a0 0x635de30', 'field 177 4 -4 _ZN99_$LT$alloc..collections..btree..map..IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17he0aa697c1db607edE 0x2cdf0 0x52514e0 -', 'field 214 9 -4 _rjem_sdallocx 0xb7e88 0x64df4a0 0x635de30', 'field 222 4 -4 _Unwind_Resume 0xaf7f0 0x63f0a50 -', 'raw 208 of 226 outside 202 flips rejected 226', '0x585c920 0x585ca78 0x2d100 _ZN94_$LT$alloc..collections..vec_deque..VecDeque$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h617344be38db5292E 912c00be565fcadad433e7babbd0908ffb5e9b2bcdf1097563908e73c118723e', 'FDE 0x1383608 CFI target/source 410e10420e18420e20420e28420e30410e38410e4083078c068d058e048f03860202cc0e38410e30420e28420e20420e18420e10410e08410e4000 410e10420e18420e20420e28420e30410e38410e4083078c068d058e048f03860202cc0e38410e30420e28420e20420e18420e10410e08410e4000 LSDA ff9b31012b72058f020077330000aa0108e20100b201430000f5010f890201a5020fd20201b9020bcc0201c4021400007f000000', 'field 90 9 -4 _rjem_sdallocx 0xb7e88 0x64df4a0 0x635de30', 'field 115 4 -4 _ZN4core3ptr33drop_in_place$LT$main..Parent$GT$17hcaa154e597a6dc7dE.llvm.16432409979049491340 0x2ced0 0x57e26f0 -', 'field 174 4 -4 _ZN4core3ptr33drop_in_place$LT$main..Parent$GT$17hcaa154e597a6dc7dE.llvm.16432409979049491340 0x2ced0 0x57e26f0 -', 'field 256 4 -4 _ZN4core3ptr68drop_in_place$LT$$LP$$u5b$u8$u3b$$u20$32$u5d$$C$main..Header$RP$$GT$17hdc36a8d8933c5160E.llvm.16432409979049491340 0x2d030 0x57d9340 -', 'field 267 9 -4 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup 0xb7fa8 0x64df4c0 0x1680cab', 'field 304 4 -4 _ZN4core3ptr68drop_in_place$LT$$LP$$u5b$u8$u3b$$u20$32$u5d$$C$main..Header$RP$$GT$17hdc36a8d8933c5160E.llvm.16432409979049491340 0x2d030 0x57d9340 -', 'field 320 4 -4 _ZN4core3ptr78drop_in_place$LT$$u5b$$LP$$u5b$u8$u3b$$u20$32$u5d$$C$main..Header$RP$$u5d$$GT$17ha6cf21a7a6261393E.llvm.16432409979049491340 0x2d060 0x57d9b70 -', 'field 328 4 -4 _Unwind_Resume 0xaf7f0 0x63f0a50 -', 'field 334 9 -4 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup 0xb7fa8 0x64df4c0 0x1680cab', 'field 340 9 -4 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup 0xb7fa8 0x64df4c0 0x1680cab', 'raw 316 of 344 outside 304 flips rejected 344', '0x57d9b70 0x57d9c07 0x2d060 _ZN4core3ptr78drop_in_place$LT$$u5b$$LP$$u5b$u8$u3b$$u20$32$u5d$$C$main..Header$RP$$u5d$$GT$17ha6cf21a7a6261393E.llvm.16432409979049491340 3fb75f13af4d8c7761e23fd903b42a2677136d9ce7aee5882ced16542c92509b', 'FDE 0x1377e00 CFI target/source 420e10420e18420e20410e28410e3083058c048e038f02024f0e28410e20420e18420e10420e08410e3000 420e10420e18420e20410e28410e3083058c048e038f02024f0e28410e20420e18420e10420e08410e3000 LSDA ff9b1901122a085f0032430000750f91010184011300007f00000000', 'field 24 9 -4 _rjem_sdallocx 0xb7e88 0x64df4a0 0x635de30', 'field 46 4 -4 _ZN4core3ptr33drop_in_place$LT$main..Parent$GT$17hcaa154e597a6dc7dE.llvm.16432409979049491340 0x2ced0 0x57e26f0 -', 'field 128 4 -4 _ZN4core3ptr68drop_in_place$LT$$LP$$u5b$u8$u3b$$u20$32$u5d$$C$main..Header$RP$$GT$17hdc36a8d8933c5160E.llvm.16432409979049491340 0x2d030 0x57d9340 -', 'field 141 4 -4 _Unwind_Resume 0xaf7f0 0x63f0a50 -', 'field 147 9 -4 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup 0xb7fa8 0x64df4c0 0x1680cab', 'raw 137 of 151 outside 131 flips rejected 151', '0x57d9340 0x57d936d 0x2d030 _ZN4core3ptr68drop_in_place$LT$$LP$$u5b$u8$u3b$$u20$32$u5d$$C$main..Header$RP$$GT$17hdc36a8d8933c5160E.llvm.16432409979049491340 a2d551f5919830043be69dfd20d31b22ae895cfaca3ff94eee18ff98c6a32c5c', 'FDE 0xf94804 CFI target/source 4a0e1083025a0e08c30000 4a0e1083025a0e08c30000 LSDA ', 'field 28 9 -4 _rjem_sdallocx 0xb7e88 0x64df4a0 0x635de30', 'field 41 4 -4 _ZN4core3ptr33drop_in_place$LT$main..Parent$GT$17hcaa154e597a6dc7dE.llvm.16432409979049491340 0x2ced0 0x57e26f0 -', 'raw 38 of 45 outside 37 flips rejected 45', '0x52514e0 0x5251583 0x2cdf0 _ZN99_$LT$alloc..collections..btree..map..IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17he0aa697c1db607edE 88ed6c73e69bc8f3e172de014fb22bac4964e6ef07a17230f9d6479def6fc870', 'FDE 0x13372f8 CFI target/source 420e10420e18420e20410e28440e4083058c048e038f0202770e28410e20420e18420e10420e08410e4000 420e10420e18420e20410e28440e4083058c048e038f0202770e28410e20420e18420e10420e08410e4000 LSDA ff9b1d01180062000062088a01006a2300008d01089d010195010e00007f0000', 'field 21 4 -4 _ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next17h71cec3c9b7bd38a4E.llvm.4794253697632012324 0x2c380 0x51e6650 -', 'field 40 9 -4 _rjem_sdallocx 0xb7e88 0x64df4a0 0x635de30', 'field 102 4 -4 _ZN4core3ptr33drop_in_place$LT$main..Parent$GT$17hcaa154e597a6dc7dE.llvm.4794253697632012324 0x2c220 0x51c4200 -', 'field 113 4 -4 _ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next17h71cec3c9b7bd38a4E.llvm.4794253697632012324 0x2c380 0x51e6650 -', 'field 145 4 -4 _ZN4core3ptr206drop_in_place$LT$$LT$alloc..collections..btree..map..IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$..drop..DropGuard$LT$$u5b$u8$u3b$$u20$32$u5d$$C$main..Header$C$alloc..alloc..Global$GT$$GT$17h2d6cd7c8877aca20E.llvm.4794253697632012324 0x2c190 0x51bf770 -', 'field 153 4 -4 _Unwind_Resume 0xaf7f0 0x63f0a50 -', 'field 159 9 -4 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup 0xb7fa8 0x64df4c0 0x1680cab', 'raw 139 of 163 outside 135 flips rejected 163', '0x51bf770 0x51bf7fc 0x2c190 _ZN4core3ptr206drop_in_place$LT$$LT$alloc..collections..btree..map..IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$..drop..DropGuard$LT$$u5b$u8$u3b$$u20$32$u5d$$C$main..Header$C$alloc..alloc..Global$GT$$GT$17h2d6cd7c8877aca20E.llvm.4794253697632012324 88ca4807c28c38686f6cbcd64b2f6c336477bcc5f25e0ed073a7e5d851a00469', 'FDE 0xf5ec24 CFI target/source 420e10420e18420e20410e28440e4083058c048e038f0202790e28410e20420e18420e10420e08 420e10420e18420e20410e28440e4083058c048e038f0202790e28410e20420e18420e10420e08 LSDA ', 'field 21 4 -4 _ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next17h71cec3c9b7bd38a4E.llvm.4794253697632012324 0x2c380 0x51e6650 -', 'field 40 9 -4 _rjem_sdallocx 0xb7e88 0x64df4a0 0x635de30', 'field 56 4 -4 _ZN4core3ptr33drop_in_place$LT$main..Parent$GT$17hcaa154e597a6dc7dE.llvm.4794253697632012324 0x2c220 0x51c4200 -', 'field 67 4 -4 _ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next17h71cec3c9b7bd38a4E.llvm.4794253697632012324 0x2c380 0x51e6650 -', 'raw 129 of 140 outside 124 flips rejected 140', 'unmatched helper 0x57e26f0 source/target 277 443', 'unmatched helper 0x51c4200 source/target 277 521', 'unmatched helper 0x51e6650 source/target 958 938', 'already counted 0x585c920 node115-foundation-map-wide-585c920', 'already counted 0x52514e0 node115-foundation-map-wide-52514e0', 'already counted 0x51bf770 node115-p03drop-51bf770', 'three rust-core FDEs 422 raw 383 outside 370']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if main_rs_exact_mismatch(open(_exact_dir / 'main.rs').read().splitlines()):
        raise AssertionError('main.rs exact mismatch')
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use verify.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    assert arc.digest(target.data) == arc.SHA
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    caller = 0x5a8e320
    body = target.body(caller)
    assert body[7:12] == bytes.fromhex("488d7b18e8")
    assert arc.destination(body, caller, 12) == INDEX
    print("caller", hex(caller+11), body[7:16].hex(), hex(INDEX))
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    arc.OUT = Path("work/re001-header-index")
    src, repeat, plain = map(arc.Build, ("first", "repeat", "plain"))

    def index(img):
        pc, = [p for p, (name, _) in img.functions.items() if "drop_in_place$LT$main..Index$GT$" in name]
        return pc

    assert index(src) == index(repeat)
    sizes = [len(img.body(index(img))) for img in (plain, src)]
    print("Index without/with retained tree iterator", sizes)
    assert sizes == [140, 226]
    seen = {INDEX: index(src)}
    binary, ev = HERE / "bodies.bin", HERE / "windows.json"
    records, controls, bodies, rows = [], [], bytearray(), []
    for va in FIELDS:
        a, rec = scan(src, target, va, seen)
        pc = seen[va]
        assert a == repeat.body(pc) and metadata(src, pc) == metadata(repeat, pc)
        assert src.functions[pc] == repeat.functions[pc]
        assert all(src.fields[pc+r["offset"]] == repeat.fields[pc+r["offset"]] for r in rec["relocations"])
        if va not in LABELS:
            controls.append(rec)
            continue
        rows.append(dict(id=f"node115-foundation-header-index-{va:x}",
                         label="Header index cleanup layout witness, " + LABELS[va],
                         component="foundation", dependency="rust-core", target="node115",
                         start=va, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
                         source=dict(path=str(binary), encoding="binary", offset=len(bodies),
                                     body_sha256=arc.digest(a)),
                         source_kind="rustc 1.95.0 ThinLTO drop glue with inferred header layout",
                         boundary_basis="Complete .text FDE with incoming direct call and CFI check",
                         evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", len(rows), "relocations"])))
        bodies.extend(a)
        records.append(rec)
    for _, dest, _ in (A, B, NEXT):
        print("unmatched helper", hex(dest), "source/target", len(src.body(seen[dest])), len(target.body(dest)))
    result = dict(target_sha256=arc.SHA, windows=records, registered_controls=controls)
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: bytes(bodies)}
    registry = arc.load()
    valid = [w for w in registry["windows"] if w["target"] == "node115"]
    for r in controls:
        w, = [w for w in valid if w["start"] == r["start"]]
        assert w["end"] == r["end"] and w["target_body_sha256"] == r["target_body_sha256"]
        print("already counted", hex(r["start"]), w["id"])
    overlaps = [w for w in valid if any(w["start"] < r["end"] and w["end"] > r["start"] for r in rows)]
    pins = {str(k): arc.digest(v) for k, v in files.items()}
    if "--register" in sys.argv:
        assert all(w in rows for w in overlaps), [w["id"] for w in overlaps]
        for path, data in files.items():
            path.write_bytes(data)
        arc.upsert_windows(rows, shard=arc.SHARD, evidence=pins)
    else:
        assert sorted(overlaps, key=lambda w: -w["start"]) == rows
        assert all(path.read_bytes() == data for path, data in files.items())
        assert all(registry["evidence_sha256"][k] == v for k, v in pins.items())
    print("three rust-core FDEs", len(bodies), "raw", sum(r["raw_equal_bytes"] for r in records),
          "outside", sum(r["unmasked_equal_bytes"] for r in records))


if __name__ == "__main__":
    main()
