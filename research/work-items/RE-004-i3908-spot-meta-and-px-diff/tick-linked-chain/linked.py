"""Compare the linked Rust lookup before running generated inputs through it."""
from collections import Counter
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path[:0] = [str(here.parent/d) for d in ("tick-hash-chain", "fixed-tick-index")]
import chain
import replay as lookup
from chain import elf


def build(tmp):
    tick = chain.source()
    harness = (here.parent/"tick-native-layout/run.rs").read_text()
    harness = harness.replace("../tick-caller/tick.rs", "tick.rs")
    # Only rustc 1.95 x86-64. RandomState consists of two unrestricted u64s.
    # Check the order via full returned hashes against the static interpreter.
    harness = harness.replace("                seeds,", """
                seeds: unsafe { std::mem::transmute::<[u64; 2], RandomState>(seeds) },""")
    harness = harness.replace("// Mask bounds", """println!("{}", digest(&meta.seeds, token));
            // Mask bounds""")
    (tmp/"tick.rs").write_text(tick)
    (tmp/"run.rs").write_text(harness)
    print("tick and driver", elf.sha(tick.encode()), elf.sha(harness.encode()))
    args = ["rustc","--edition=2024","-O","-Coverflow-checks=yes","-Ccodegen-units=1",
            "--emit=obj,link","run.rs"]
    print(*args)
    exe, obj = tmp/"run", tmp/"run.o"
    builds = []
    for _ in range(2):
        sp.run(args,cwd=tmp,check=True)
        builds.append((elf.sha(exe.read_bytes()),elf.sha(obj.read_bytes())))
    assert builds[0] == builds[1]
    print("two identical builds", *builds[0])
    chain.check(obj)
    offsets = verify_links(obj, exe)
    assert len(set(offsets)) == 15
    for offset in offsets:
        try:
            verify_links(obj, exe, offset)
        except (AssertionError, KeyError, ValueError):
            continue
        raise AssertionError("accepted changed linked destination")
    print("rejected 15 corrupted linked destinations")
    return exe, tick


def verify_links(obj, exe, corrupt=None):
    report = print if corrupt is None else lambda *args: None
    offsets = []
    image, data = exe.read_bytes(), obj.read_bytes()
    if corrupt is not None:
        image = bytearray(image)
        image[corrupt] ^= 1
    table = sp.check_output(["nm","-S",exe],text=True).splitlines()
    names = {0x3d1a200:" T tick",0x3ed2180:"code5probe17h",
             chain.HASH:"code6digest17h",chain.WRITE:"sip..Hasher"}
    symbols = {}
    for va, key in names.items():
        row, = [r.split() for r in table if key in r and (va != chain.WRITE or "5write17h" in r)]
        symbols[va] = (int(row[0],16),int(row[1],16),row[-1])
    sections = elf.sections(image)
    rel = {a:v for a,k,v in struct.iter_unpack("<QQq",elf.section(image,".rela.dyn")) if k == 8}
    locations = {0x6476678:(72,24),0x6493b30:(79,59),0x647a958:(62,19),
                 0x647a970:(52,25),0x647a850:(54,28),0x647a940:(61,13)}
    panics = {elf.bounds:"panic_bounds_check",elf.overflow:"panic_const_add_overflow"}

    def read(a,n):
        s, = [s for s in sections if s["flags"] & 2 and s["type"] != 8
              and s["address"] <= a and a+n <= s["address"]+s["size"]]
        off = a-s["address"]+s["offset"]
        return image[off:off+n]

    edges = 0
    for va,(addr,n,sym) in symbols.items():
        sec, = [s for s in sections if s["flags"] & 2 and s["type"] != 8
                and s["address"] <= addr and addr+n <= s["address"]+s["size"]]
        off = addr-sec["address"]+sec["offset"]
        body = image[off:off+n]
        report(hex(va), hex(addr), sym, n, body.hex())
        raw = elf.section(data, ".text."+sym)
        assert n == len(raw) == elf.ends[va]-va
        if va == chain.WRITE:
            assert body == raw
            continue
        plan = {a:d for a,d in elf.plans.values()}
        plan[chain.HASH] = [chain.WRITE]
        rels = elf.section(data, ".rela.text."+sym)
        rebuilt = bytearray(body)
        for (i,info,add), dest in zip(struct.iter_unpack("<QQq",rels),plan[va],strict=True):
            offsets.append(off+i)
            local = addr+i+4+struct.unpack_from("<i",body,i)[0]
            assert add == -4
            if dest in symbols:
                assert info & 0xffffffff == 4 and body[i-1] == 232
                assert local == symbols[dest][0]

                edges += 1
                report("direct",hex(addr+i-1),hex(local),"=>",hex(dest))
            else:
                if dest in panics:
                    assert info & 0xffffffff == 9
                    symbol, = [r.split() for r in table if r.endswith(panics[dest])]
                    assert rel[local] == int(symbol[0],16)
                    report("panic",hex(local),hex(rel[local]),symbol[-1],"=>",hex(dest))
                else:
                    assert info & 0xffffffff == 2
                    length,line,col = struct.unpack("<QII",read(local+8,16))
                    assert (line,col) == locations[dest] and read(rel[local],length) == b"tick.rs"
                    report("location",hex(local),line,col,"=>",hex(dest))
            struct.pack_into("<i",rebuilt,i,dest-va-i-4)
        assert rebuilt == elf.read(va,n)
    assert edges == 3
    return offsets


def exercise(exe, tick):
    line, = [i for i,s in enumerate(tick.splitlines(),1) if "== rows[row]" in s]
    expected, inputs, counts = [], [], Counter()
    im = lookup.native.Image()
    try:
        triples = lookup.native.stimuli()
        for j,triple in enumerate(triples):
            h, _ = lookup.native.evaluate(im,triple)
            k = triple[2]
            for group in range(8):
                start = (h+8*group*(group+1)) % 128
                hit = (start+j%16) % 128
                for mode in range(3):
                    ctrl, slots = [128]*128, [0]*128
                    # Multiple same-tag nonkeys, one terminal empty, rest deleted.
                    for lane in range(16):
                        ctrl[(start+lane)%128] = h >> 57
                    ctrl[(hit+1 if j%16 != 15 else hit-1)%128] = 255
                    slots[hit] = [1,0,2**64-1][mode]
                    ctrl += ctrl[:15]
                    outcome = lookup.oracle(h,k,[k^1,k],slots,ctrl)
                    assert outcome == ["1","0",f"bounds {2**64-1} 2"][mode]
                    answer = ["1000","0",f"panic {line}:28"][mode]
                    counts[answer] += 1
                    expected.extend([str(h),answer])
                    inputs.append(" ".join(map(str,[1,*triple,2,k^1,k,128,*slots,*ctrl])))
    finally:
        im.close()
    payload = ("\n".join(inputs)+"\n").encode()
    out = sp.check_output([exe],input=payload,timeout=60)
    assert out.decode().splitlines() == expected
    print("distinct triples",len(triples),"hash and lookup comparisons",len(inputs),dict(counts))
    print("streams",elf.sha(payload),elf.sha(out))


with tempfile.TemporaryDirectory(dir="work") as tmp:
    exercise(*build(Path(tmp)))
