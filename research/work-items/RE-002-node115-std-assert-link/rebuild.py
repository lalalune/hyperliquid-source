"""Link Rust assertion, panic and formatter methods in Linux x86-64 node 115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FILES = HERE.parent/"RE-002-node115-std-files-link"
SCRIPT = FILES/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "b0fec4a6fa35f162025d061852dd5d9294ed4adabe8aa29e47b7765e728c7a9d":
    raise ValueError("changed file-operation proof")
fs = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray = fs.ray
base, db, url, digest, require = fs.base, fs.db, fs.url, fs.digest, fs.require
LOCK = "3abe93016c91e14e5af43758fed9f7f86b2345284de19e2b6701630a6d93ee4f"
LIBCORE = "ab33e4effb345047ed8302d2d278518b04ab70d53f21cc9924066394bfc8d4e2"
HELD = "df928bda9426eec9055a08ae8f30efe43fd6fab58f79ff388a1a9de0f194cb89"
NEIGHBOR = "b348fcd52cdfea4b0d8a126a80ef935e88413dcb216566d4c923aec524afb02e"
PRIOR = {k: v for k, v in fs.PRIOR.items() if k.startswith("sysroot-")}
PRIOR.update({
    "held-helper-link/linked-code.bin": "b58616990819b57b5f405c1432e349eceaa6b19302129f9c48e690fea424d8c1",
    "thin-sysroot-neighbor-link/linked-code.bin": "74aadec4734e73120456c0d09874d87f6642a2b24583db502488f34c94e3dfd7",
})
S, C, B, A = "std-0", "core-0", "libcore", "assertdispatch_core"
RUNS = [(0x167bb81, 0x167bc20), (0x1680b70, 0x1680eb0), (0x1687260, 0x16876b0),
        (0x1688720, 0x1688810), (0x5c754da, 0x5c75579)]
JOBS = [(A, 3, 0x167bb81), (A, 5, 0x167bbb6), (A, 7, 0x167bbeb),
        (C, 57, 0x1680b70), (C, 65, 0x1680c30), (C, 71, 0x1680cbf), (C, 76, 0x1680d35),
        (C, 133, 0x1687260), (A, 102, 0x1687270), (C, 134, 0x16873c0),
        (B, 589, 0x1687570), (B, 591, 0x1687580), (C, 138, 0x1687590),
        (B, 720, 0x1688720), (C, 152, 0x1688780), (C, 154, 0x16887a0),
        (S, 188, 0x5c754da), (S, 190, 0x5c7550f), (S, 192, 0x5c75544)]


def load(args):
    e = fs.wr.load(args)
    db.checked(HERE/"probe/Cargo.lock", LOCK)
    e.held = json.loads(db.checked(HERE.parent/"RE-002-node115-held-helper-link/linked-comparison.json", HELD))
    e.neighbor = json.loads(db.checked(HERE.parent/"RE-002-node115-thin-sysroot-neighbor-link/linked-comparison.json",
                                       NEIGHBOR))
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    path, = sorted(d.glob("assertdispatch-*.core-*.rcgu.o.rcgu.o"))
    e.objects[A] = db.Object(path.read_bytes())
    libdir = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    path = libdir/"libcore-120cbae4e86ec454.rlib"
    db.checked(path, LIBCORE)
    member = "core-120cbae4e86ec454.core.c1f1a4ba060b9bfa-cgu.0.rcgu.o"
    e.objects[B] = db.Object(subprocess.check_output(["ar", "p", path, member]))
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    libcore_sha256=LIBCORE, lock_sha256=LOCK, previous_images=PRIOR, neighbor_sha256=NEIGHBOR,
                    held_sha256=HELD, tables=[], literals=[], alternatives=[])
    e.alts, e.extra = {}, {}
    for u, i, va in JOBS:
        o = e.objects[u]
        require(o.names[i].startswith(".text.") and va in base.options(e, u, i) and
                va+len(o.data(i)) == e.frames[va]["end"] and va%o.sec[i][8] == 0, "source body "+hex(va))
        e.placed[u, i] = va
    return e


def methods(e):
    core, lib, obj = e.objects[C], e.objects[B], e.objects[A]
    # The three core and three std shims have identical unlinked bytes.
    # Preserve each source order. The usize entry and preceding std
    # slice entry have independent earlier witnesses.
    candidates = base.options(e, A, 3, True)
    shims = JOBS[:3]+JOBS[-3:]
    require(candidates == [x for _, _, x in shims] and
            all(e.objects[u].data(i) == obj.data(3) and e.objects[u].sec[i][8] == 1 for u, i, _ in shims),
            "six complete cold sections")
    require(e.openssl["openssl-probe"]["assertion"]["helper"] == e.placed[A, 5] and
            e.old[0x5c754a1]["end"] == e.placed[S, 188] and "assert_failedAhj4_" in e.old[0x5c754a1]["label"],
            "independent assertion order witnesses")
    e.placed[A, 60], = base.options(e, A, 60, True)
    require(e.placed[A, 60] == e.placed[C, 76], "common inner assertion method")
    # The two 23-byte Arguments methods are byte-identical. The retained
    # float Display section separates their definitions in the archive.
    left, right = e.placed[B, 720], e.placed[C, 152]
    require(lib.data(720) == lib.data(734) == core.data(152) and
            lib.names[734] == core.names[152] and "9ArgumentsNtB5_5Debug3fmt" in lib.names[720] and
            "floatdNtB7_7Display3fmt" in lib.names[726] and base.options(e, B, 726) == [0x1688740] and
            base.options(e, B, 720, True) == [left, right] and left < 0x1688740 < right, "Arguments order")
    e.alts[e.slots[right][0]] = e.slots[left]
    # vtable order and method extents in the core range eliminate generic
    # copies of the same short forwarding bodies elsewhere in the ELF.
    for i in (133, 134, 138):
        require([x for x in base.options(e, C, i) if RUNS[2][0] <= x < RUNS[2][1]] == [e.placed[C, i]],
                "local core helper")
    require(core.data(133) == core.data(47), "same fixed forwarding bytes")
    e.report["method_order"] = dict(shims=candidates, arguments=[left, right],
                                    forwarded_alias=core.names[47], float_display=0x1688740)
    # The aliases in the GOT point to one Display implementation. The
    # URL proof independently identifies the usize entry, leaving u64.
    sym, = [s for s in e.definitions if "num3impjNtB9_7Display3fmt" in s]
    usize = base.address(e, C, sym, 0, 0, 9)
    dest, = base.options(e, C, 171, True)
    require(dest == e.relative[usize] and "num3impyNtB9_7Display3fmt" in core.names[171], "display aliases")
    u64, = [p for p in e.slots[dest] if p != usize]
    e.alts[u64] = [usize]
    e.extra[C, 171, 0] = u64
    e.report["display"] = dict(usize=usize, u64=u64, shared_method=dest)
    # Each of the two IP forwarding thunks has a different, unique
    # formatter destination at the other end of its GOT entry.
    ip = []
    for i, h in [(589, 714), (591, 940)]:
        require(lib.relocations(i)[0][2][2] == h, "IP formatter")
        method, = base.options(e, B, h, True)
        address, = e.slots[method]
        ip.append(address)
    e.alts[ip[0]], e.alts[ip[1]] = [ip[1]], [ip[0]]


def tables(e):
    # Locate the core vtable run by the unique 406-byte u64 formatter
    # and the std tables by each unique matching Debug method.
    anchors = []
    for u, i, j in [(A, 156, 106), (S, 967, 778), (S, 944, 780), (S, 969, 782)]:
        method, = base.options(e, u, j)
        obj = e.objects[u]
        raw = obj.data(i)
        ptr, = [a-24 for a, dest in e.relative.items() if dest == method and
                e.tables[a-e.tb-24:a-e.tb+8] == raw]
        e.placed[u, j] = method
        ray.rand.table(e, u, i, ptr)
        anchors.append(ptr)
    e.placed[A, 104] = e.placed[C, 134]
    for i, delta in [(152, 64), (154, 32)]:
        ptr = anchors[0]-delta
        ray.rand.table(e, A, i, ptr)
        anchors.append(ptr)
    for ptr in anchors:
        e.alts[ptr] = [x for x in anchors if x != ptr]
    # The PadAdapter table has three methods and a 24-byte header.
    obj = e.objects[A]
    target, = base.options(e, A, 97)
    ptr, = [a-24 for a, dest in e.relative.items() if dest == target and
            e.tables[a-e.tb-24:a-e.tb+24] == obj.data(172)]
    for p, _, (_, _, j, _), _ in obj.relocations(172):
        require(e.relative[ptr+p] in base.options(e, A, j), "PadAdapter method")
        e.placed[A, j] = e.relative[ptr+p]
    ray.rand.table(e, A, 172, ptr)


def constants(e):
    core, lib, opt = e.objects[C], e.objects[B], e.objects[A]
    # A merged format string must start on a string boundary. Keep
    # interior substring matches as explicit rejected alternatives.
    for i, v in [(57, 0), (65, 452)]:
        word = core.data(223)[v:].split(b"\0")[0]+b"\0"
        all_ = [m.start()+e.rb for m in re.finditer(re.escape(word), e.ro)]
        options = [x for x in all_ if x == e.rb or not e.ro[x-e.rb-1]]
        if i == 57:
            prior, = [r for r in e.held["records"] if r["start"] == 0x1680ba0]
            chosen, = [f["address"] for f in prior["fields"] if f["role"] == "format"]
            require(chosen in options and "mutably_borrowed" in prior["symbol"], "other borrow panic")
            e.alts[chosen] = [x for x in options if x != chosen]
        else:
            chosen, = options
            e.alts[chosen] = [x for x in all_ if x != chosen]
        e.extra[C, 223, v] = chosen
        e.report["literals"].append(["format", i, v, chosen, len(all_), options])
    # First locate two independent runs of punctuation in .rodata.
    # The optional comma after the closing parenthesis is not retained.
    left = base.literal(e, b"".join(core.data(i) for i in range(208, 216)))
    for src, dst in [(212, 162), (213, 163), (214, 164)]:
        require(core.data(src) == opt.data(dst), "matching punctuation")
        e.data[A, dst] = left+sum(len(core.data(i)) for i in range(208, src))
    tail = (216, 217, 218, 219, 220, 222)
    ptr = base.literal(e, b"".join(core.data(i) for i in tail))
    require(opt.data(167) == core.data(220), "closing parenthesis")
    e.data[A, 167] = ptr+sum(len(core.data(i)) for i in tail[:4])
    # The merged four-byte words follow the verified eight-byte group
    # and precede the first copy of the core length table.
    lo = e.openssl["openssl-probe"]["merge"]["bounds"][1]
    hi = e.rb+e.ro.index(core.data(302))
    require(opt.names[215] == ".rodata.cst4" and opt.data(215)[4:] == b"NoneSome", "option constants")
    for v in (4, 8):
        word = opt.data(215)[v:v+4]
        all_ = [m.start()+e.rb for m in re.finditer(re.escape(word), e.ro)]
        addr, = [x for x in all_ if x%4 == 0 and lo < x < hi]
        e.extra[A, 215, v] = addr
        e.alts[addr] = [x for x in all_ if x != addr]
        e.report["literals"].append(["option", v, lo, hi, addr])
    # Independent prior u64 Debug formatter supplies the two digit
    # tables and the shared hexadecimal prefix.
    proof, = [r for r in e.neighbor["records"] if r["id"] == "node115-thinlto-16873d0"]
    require(proof["source_sha256"] == digest(opt.data(106)) and
            proof["sha256"] == digest(base.expected(e, e.placed[A, 106])), "earlier formatter")
    for n, j, v, length in [(1, 30, 176, 16), (2, 30, 192, 16), (3, 291, 0, 2)]:
        ptr = proof["references"][n]["address"]
        require(core.data(j)[v:v+length] == e.ro[ptr-e.rb:ptr-e.rb+length], "hexadecimal literal")
        e.extra[C, j, v] = ptr
    e.alts[e.extra[C, 30, 192]] = [e.extra[C, 30, 176]]
    # The two opposite formatting choices have equal unlinked bytes.
    va = e.placed[C, 154]
    require(core.data(154) == core.data(150) and "UpperHex" in core.names[154] and
            "LowerHex" in core.names[150] and "LowerHex" in e.old[va]["label"], "hex aliases")
    fields = fields_for(e, C, 150)
    wrong = ray.apply(e, core.data(150), va, fields)
    require(wrong != base.expected(e, va), "lowercase alternative")
    e.report["lowercase"] = dict(symbol=core.names[150], fields=fields, sha256=digest(wrong))


def switch(e):
    core = e.objects[C]
    addr = base.literal(e, b"".join(core.data(i) for i in (242, 243, 244, 245, 248)))
    fields = []
    for p, k, (_, _, j, v), ad in core.relocations(299):
        require((p, k, j, v, ad) == (4*len(fields), 2, 242+len(fields), 0, p), "switch case")
        fields.append((p, addr, ad))
        addr += len(core.data(j))
    raw = core.data(299)
    end = base.literal(e, core.data(301))
    require(len(raw) == 12 and core.sec[299][8] == 4 and core.sec[301][8] == 8, "switch alignment")
    trials = []
    for pos in (end-16, end-12):
        linked = db.prior.apply_pc32(raw, pos, fields)
        trials.append([pos, digest(linked), linked+bytes(end-pos-12) == e.ro[pos-e.rb:end-e.rb]])
    pos, = [x for x, _, ok in trials if ok]
    linked = db.prior.apply_pc32(raw, pos, fields)
    controls = []
    for n, (p, target, add) in enumerate(fields):
        moved = fields.copy()
        moved[n] = p, target+1, add
        wrong = db.prior.apply_pc32(raw, pos, moved)
        require(wrong != linked, "case mutation")
        controls.append(digest(wrong))
    e.data[C, 299] = pos
    e.alts[pos] = [x for x, _, ok in trials if not ok]
    e.report["switch"] = dict(va=pos, options=trials, fields=fields, controls=controls, sha256=digest(linked))
    return linked


def fields_for(e, u, i):
    obj = e.objects[u]
    out = []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        require(k in (2, 4, 9), "source field")
        if (u, j, v) in e.extra:
            require(k == (9 if (u, j) == (C, 171) else 2), "literal or shared GOT")
            dest = e.extra[u, j, v]
        elif s in e.special:
            require(k == 9, "GOT binding")
            dest = e.special[s]
        else:
            dest = base.address(e, u, s, j, v, k)
        out.append([p, k, url.symbol(s or obj.names[j]), dest, add])
    return out


def link(e, u, i):
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
    fields = fields_for(e, u, i)
    linked = ray.apply(e, raw, va, fields)
    require(linked == base.expected(e, va), "complete FDE "+hex(va))
    controls = []
    for n, (p, _, _, _, _) in enumerate(fields):
        moved = [x.copy() for x in fields]
        moved[n][3] += 1
        wrong = ray.apply(e, raw, va, moved)
        require(wrong != linked, "shifted field")
        controls.append([p, digest(wrong)])
    if not controls:
        require((u, i) == (C, 133), "short unrelocated methods")
        wrong = bytes([raw[0]^1])+raw[1:]
        require(wrong != linked, "byte mutation")
        controls.append([0, digest(wrong)])
    alternatives = [(selected, x) for selected in sorted({f[3] for f in fields})
                    for x in e.alts.get(selected, [])]
    for selected, other in alternatives:
        trial = [[p, k, s, other if d == selected else d, add] for p, k, s, d, add in fields]
        wrong = ray.apply(e, raw, va, trial)
        require(wrong != linked, "alternate placement")
        e.report["alternatives"].append([va, selected, other, digest(wrong)])
    symbol = url.symbol(obj.names[i].removeprefix(".text.").removeprefix("unlikely."))
    build = dict(unit=u, section_index=i, symbol=symbol, fields=fields, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    dep = "rust-std" if u == S else "rust-core"
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked



def rebuild(args, tmp):
    e = load(args)
    methods(e)
    tables(e)
    constants(e)
    jump = switch(e)
    keys = {x: (u, i) for u, i, x in JOBS}
    rows, existing, linked = [], [], {}
    data, text = bytearray(), bytearray()
    inputs = {"research/work-items/RE-002-node115-"+p: db.checked(ROOT/("research/work-items/RE-002-node115-"+p), h)
              for p, h in PRIOR.items()}
    for va in sorted(x for x in e.frames if any(left <= x < right for left, right in RUNS)):
        end = e.frames[va]["end"]
        matches = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
        if matches:
            old, = matches
            require(old["start"] == va and old["end"] == end and
                    old["target_body_sha256"] == digest(base.expected(e, va)), "ledger interval")
            source = old["source"]
            if source["body_sha256"] == old["target_body_sha256"]:
                offset = source["offset"]
                code = inputs[source["path"]][offset:offset+end-va]
                require(digest(code) == source["body_sha256"] and code == base.expected(e, va), "prior body")
                existing.append(dict(id=old["id"], start=va, length=end-va, sha256=digest(code),
                                     path=source["path"], offset=offset))
                linked[va] = code
                continue
        row, code = link(e, *keys[va])
        linked[va] = code
        if matches:
            require(source["body_sha256"] == row["unlinked_sha256"], "prior unlinked section")
            row.update(id=old["id"], length=end-va, component=old["component"], dependency=old["dependency"],
                       prior_sha256=source["body_sha256"], status="upgrade")
        else:
            row.update(id=f"node115-assert-{va:x}", end=end, status="new")
        row["offset"] = len(data)
        data.extend(code)
        rows.append(row)
    require(len(existing) == 15 and len(rows) == 19, "previously exact methods")
    runs = []
    for first, stop in RUNS:
        layout, joined = [], bytearray()
        for va in sorted(x for x in e.frames if first <= x < stop):
            end = e.frames[va]["end"]
            require(len(linked[va]) == end-va, "adjacent FDE")
            if va%16 and layout:
                require(layout[-1]["end"] == va, "packed cold sections")
                layout[-1]["end"] = end
            else:
                layout.append(dict(start=va, end=end, offset=len(joined)))
            joined.extend(linked[va])
        if first%16:
            require(len(joined) == stop-first == 3*53, "three packed assertion sections")
            block = joined
        else:
            block = base.codec.uw.z.align_text(tmp, layout, joined, first)
        require(block == e.text[first-e.base:stop-e.base], "aligned text")
        runs.append(dict(first=first, stop=stop, methods=sum(first <= x < stop for x in linked), offset=len(text), bytes=len(block),
                         padding=len(block)-len(joined), sha256=digest(block)))
        text.extend(block)
    report = e.report
    report.update(helpers=e.helpers, records=rows, previously_covered=existing, runs=runs,
                  code_bytes=len(data), code_sha256=digest(data), text_sha256=digest(text))
    return {"linked-jump.bin": jump, "linked-code.bin": data, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "latest", "target-dir", "crate"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, content in outputs.items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(content)
        else:
            require((HERE/name).read_bytes() == content, "changed "+name)
        print(digest(content), name)
