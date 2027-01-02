"""Static #115 signal-hook and Tokio registration, ownership and hash-table linkage."""
import argparse
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile
from hashlib import sha256
from types import SimpleNamespace

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PREV = HERE.parent/"RE-002-node115-tokio-enter-guard-link"
PREV_SHA = "6da018bacf681cb8cf8348e5490bb308d850a3453028b42e8d7efce8d295129e"
BASE = "364902a19f24ca9962f275da16c41d6b80a427835ac863e54f88a8524a2ebc4c"
KEYS = "3f97a3ec50bce323160095c7256cf293e58016e7859bc916f05f2586126deda1"
if sha256((PREV/"rebuild.py").read_bytes()).hexdigest() != \
        "b4c6384dfb4bccc012a251c6374fdda9eee769cb4d0eb56311bd992a17aae489":
    raise ValueError("previous proof")
prior = SimpleNamespace(**runpy.run_path(str(PREV/"rebuild.py")))
base, db, ray, digest, require = prior.base, prior.db, prior.ray, prior.digest, prior.require
fixed = prior.prior.prior.pool.fixed
R, Z, W = ("hook-signal_hook_registry-"+i for i in ("1", "2", "3"))
U, B, H, X, T, V, C, F = ("hook-tokio-"+i for i in ("01", "02", "05", "07", "10", "11", "12", "15"))
LOWER = ((R, (9, 12, 15)), (Z, (10, 12)), (W, (6, 8, 10, 13, 16)))
UPPER = (4, 7, 9, 12, 16, 18, 20, 22, 27, 24, 29, 31, 33, 36, 38, 41, 46, 49, 54, 56, 64, 76, 81)
EXTRA = [(B, 14), (H, 6), (H, 10), (X, 75)] + [(T, i) for i in (12, 14, 17, 27, 30, 32, 37, 40, 47, 54, 56)]
JOBS = ([(u, i) for u, indices in LOWER for i in indices if (u, i) not in ((W, 10), (Z, 10))] +
        [(U, i) for i in (4, 9, 27, 38, 54, 76, 81)] + EXTRA)


def load(args, tmp):
    e = prior.load(args)
    prior.tls(e, tmp)
    prior.statics(e, args)
    prior.hook(e, args)
    prior.donors(e)
    e.prev = json.loads(db.checked(PREV/"linked-comparison.json", PREV_SHA))
    for k in ("trials", "hook", "statics", "key_candidates"):
        require(e.prev[k] == e.report[k], "prior "+k)
    e.old = {r["start"]: r for r in json.loads(db.checked(args.current, BASE))["windows"]
             if r["target"] == "node115"}
    e.enter = {r["start"]: r for r in e.prev["records"]}
    require(not set(e.old).intersection(e.enter)-{x for x, r in e.enter.items() if r["status"] == "upgrade"},
            "enter-guard overlap")
    e.report.update(current_sha256=BASE, enter_guard_sha256=PREV_SHA, fixed=[], anchors=[], merged=[], static_refs=[])
    e.more = {}
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for prefix, count in (("signal_hook_registry", 4), ("tokio", 16)):
        for n in range(count):
            suffix = str(n).zfill(2 if count == 16 else 1)
            u = "hook-"+prefix+"-"+suffix
            path, = sorted(d.glob(f"hookprobe-*.{prefix}-*-cgu.{suffix}.rcgu.o.rcgu.o"))
            o = e.objects[u] = db.Object(path.read_bytes())
            for s, _, i, v in o.syms:
                if 0 < i < len(o.names) and s:
                    e.definitions[s] = u, i, v
    return e


def place(e):
    def group(sequence, start, stop):
        va = start
        for u, i in sequence:
            o = e.objects[u]
            raw = o.data(i)
            require(o.names[i].startswith(".text.") and o.sec[i][8] == 16 and
                    e.frames[va]["end"] == va+len(raw), "layout "+u+" "+str(i))
            opts = fixed(e, u, i, 0, base.STOP)
            require(va in opts, "shape "+hex(va))
            e.placed[u, i] = va
            e.report["fixed"].append([u, i, va, opts])
            va = (va+len(raw)+15)&-16
        require(va == stop and [e.placed[k] for k in sequence] ==
                sorted(v for v in e.frames if start <= v < stop), "full run")
    group([(u, i) for u, indices in LOWER for i in indices], 0x5c67560, 0x5c68510)
    group([(U, i) for i in UPPER], prior.START, 0x5cdf1b0)
    # Two hash table releases share one raw body but occupy different positions
    # relative to the uniquely identified WakeList destructor and iterator.
    for u, i in EXTRA + [(B, 3), (B, 27), (H, 3), (X, 84)]:
        opts = prior.options(e, u, i)
        if (u, i) == (T, 14):
            opts = [x for x in opts if e.placed[T, 12] < x < prior.options(e, T, 17)[0]]
        va, = opts
        e.placed[u, i] = va
        e.report["fixed"].append([u, i, va, opts])
    opts = prior.options(e, T, 20)
    require(opts == prior.options(e, T, 35) and len(opts) == 2 and
            e.placed[T, 17] < opts[0] < e.placed[T, 27] < e.placed[T, 32] < opts[1] < e.placed[T, 37],
            "table drop order")
    e.placed[T, 20], e.placed[T, 35] = opts
    e.report["drop_order"] = opts
    for x, y in (opts, (e.placed[U, 29], e.placed[U, 31]), (e.placed[U, 81], e.placed[W, 16]),
                 (e.placed[U, 27], e.placed[W, 8])):
        e.alts[x], e.alts[y] = [y], [x]
    for i in (7, 12, 16, 18, 20, 22, 29, 31, 33, 36, 46, 49, 64):
        row = e.enter[e.placed[U, i]]
        require(row["unlinked_sha256"] == digest(e.objects[U].data(i)) and
                row["sha256"] == digest(base.expected(e, row["start"])), "earlier match")
    require(e.placed[T, 30] == e.relative[e.data[prior.C, 128]+24], "poison formatter")


def writable(e):
    decode = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decode.detail = True

    def rip(start, site, size):
        require(start not in (e.placed[job] for job in JOBS), "disjoint witness")
        code = base.expected(e, start)
        ins, = [i for i in decode.disasm(code, start) if i.address == site]
        operand, = [v for v in ins.operands if v.type == capstone.x86.X86_OP_MEM and
                    v.mem.base == capstone.x86.X86_REG_RIP]
        require(size == operand.size, "reference width")
        va = site+ins.size+operand.mem.disp
        e.report["static_refs"].append([start, digest(code), site, ins.mnemonic, ins.bytes.hex(), size, va])
        return va

    # Each of two disjoint, identically sized loops reads and writes one qword.
    # Advance by its size to predict the immediately following aligned BSS object.
    refs = []
    for a in (0x5c4e0c0, 0x5c4e240):
        require(e.frames[a]["end"]-a == 312, "paired reference extents")
        va, = {rip(a, a+k, 8) for k in (110, 131, 149, 177, 297)}
        refs.append(va)
    o = e.objects[R]
    require(refs[1] == refs[0]+8 and "GLOBAL_DATA" in o.names[25] and o.sec[25][1] == 8 and
            o.sec[25][5] == 88 and o.sec[25][8] == 8, "BSS layout")
    bss = e.elf.get_section_by_name(".bss")
    data = e.elf.get_section_by_name(".data")
    va = refs[-1]+8
    require(va%8 == 0 and bss["sh_addr"] <= va <= bss["sh_addr"]+bss["sh_size"]-88, "BSS extent")
    e.data[R, 25] = va
    e.alts[va] = [*refs, va+8, va+88]
    first, second, end = (rip(0x5c63e10, 0x5c63e10, 1), rip(0x5c63ed0, 0x5c63ee9, 1),
                          rip(0x5c8116c, 0x5c81270, 1))
    require(first+1 == second and "GLOBAL_INIT" in o.names[26] and o.sec[26][5] == o.sec[26][8] == 4,
            "Once width")
    buf, base_addr = data.data(), data["sh_addr"]
    require(buf[first-base_addr:second-base_addr+1] == b"\xff\xff" and
            buf[end-base_addr] == 1, "neighbors")
    choices = [base_addr+x for x in range(0, len(buf)-3, 4) if buf[x:x+4] == o.data(26)]
    init, = [x for x in choices if second < x and x+4 <= end]
    e.data[R, 26] = init
    e.alts[init] = [x for x in choices if x != init]
    e.report["storage"] = dict(global_data=va, global_init=init, candidates=choices, value=o.data(26).hex())


def data(e):
    hook = e.report["hook"]

    def raw(pos, obj, i):
        buf = obj.data(i)
        require(e.tables[pos-e.tb:pos-e.tb+len(buf)] == buf, "table shape")
        return buf

    def loc(u, i, pos):
        o = e.objects[u]
        (p, k, (_, _, j, v), a), = o.relocations(i)
        require((p, k) == (0, 1), "location field")
        n, line, col = struct.unpack_from("<QII", o.data(i), 8)
        name = o.data(j)[v+a:v+a+n]
        if b"signal-hook-registry-1.4.2/" in name:
            require(name.endswith(b"/signal-hook-registry-1.4.2/src/lib.rs"), "signal source")
            name = hook["path"].encode()
        elif b"/tokio-1.53.1/" in name:
            source = name.split(b"/tokio-1.53.1/")[1]
            require(len(e.files[source.decode()][line-1]) >= col, "Tokio coordinate")
            name = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/"+source
        else:
            require(name.startswith(b"/rustc/"), "standard location path")
        ptr = base.literal(e, name)
        buf = struct.pack("<QQII", 0, len(name), line, col)
        options = [x for x, v in e.relative.items() if v == ptr and e.tables[x-e.tb:x-e.tb+24] == buf]
        if pos is None:
            pos, = options
        require(pos in options, "location "+str((u, i, line, col, hex(pos))))
        e.data[u, i] = pos
        e.alts[pos] = [x for x in options if x != pos]
        e.report["locations"].append([u, i, name.decode(), line, col, ptr, pos, options])
        return pos+24

    pos = loc(R, 18, None)
    pos = loc(R, 20, pos)
    # Raw empty hash table, then the two independent Once callbacks.
    o = e.objects[R]
    require(len(raw(pos, o, 23)) == 32 and len(o.relocations(23)) == 1, "empty signal map")
    (p, k, (_, _, j, v), a), = o.relocations(23)
    require((p, k, j, v, a) == (0, 1, 22, 0, 0), "empty signal pointer")
    empty = e.relative[pos]
    require(e.ro[empty-e.rb:empty-e.rb+16] == o.data(22) == bytes([255])*16, "empty control bytes")
    e.data[R, 23] = pos
    pos += 32
    table = raw(pos, o, 28)
    refs = []
    for p, k, (_, _, j, v), a in o.relocations(28):
        require((k, v, a) == (1, 0, 0) and e.relative[pos+p] == e.placed[R, j], "Once callbacks")
        refs.append([p, j, e.relative[pos+p]])
    require([x[0] for x in refs] == [24, 32] and len(table) == 40, "Once vtable")
    e.data[R, 28] = pos
    e.report["tables"].append([R, 28, pos, digest(table), refs])
    pos = loc(R, 30, pos+40)
    for i in (20, 22, 24, 26):
        pos = loc(W, i, pos)
    for i, pos, *_ in hook["locations"]:
        loc(U, i, pos)
    e.data[U, 89] = hook["locations"][1][1]+24
    require(e.objects[U].data(89) == e.objects[prior.A].data(114), "same signal closure table")
    pos = hook["tables"][-1][1]+32
    for i in (104, 107, 109, 111, 114, 116, 118, 120, 122, 125, 130, 132, 134, 136, 138):
        pos = loc(U, i, pos)

    # The fourth task-key proof chose the same key as the other three.
    keys = {r[0] for r in e.report["key_candidates"]}
    key, = set(e.task_keys.values())
    require(len(keys) == 2 and key in keys and len(raw(key, e.objects[V], 112)) == 8 and
            e.relative[key] in prior.options(e, V, 11), "task key")
    e.data[V, 112] = key
    empty_map = key-32
    require(len(raw(empty_map, e.objects[T], 66)) == 32 and e.relative[empty_map] == empty and
            e.objects[T].data(46)[64:80] == o.data(22), "second empty map")
    e.data[T, 66] = empty_map
    msg = base.literal(e, e.objects[V].data(127))
    pos, = [x for x, v in e.relative.items() if v == msg]
    require(len(raw(pos, e.objects[V], 128)) == 16, "context message")
    e.data[V, 128] = pos
    tag = e.dispatch["borrow"]["fields"][1][1]
    require(e.objects[V].data(117)[415:417] == e.ro[tag-e.rb:tag-e.rb+2] == b"\xc0\0", "panic format")
    e.more[V, 117, 415] = tag
    e.report["anchors"].append([empty, empty_map, key, msg, pos, tag])
    # Adjacent strings and independently deduplicated 16-byte constants.
    start = e.data[prior.H, 83]
    for i in (102, 106, 113, 124, 127):
        word = e.objects[U].data(i)
        require(word == e.ro[start-e.rb:start-e.rb+len(word)], "literal order")
        e.data[U, i] = start
        e.report["literals"].append([U, i, start, word.hex()])
        start += len(word)
    interval = e.files["src/time/interval.rs"][351].strip().split(b'"')[1]
    word = e.objects[T].data(68)
    where = base.literal(e, interval+word)+len(interval)
    e.alts[where] = [e.rb+x.start() for x in re.finditer(re.escape(word), e.ro) if e.rb+x.start() != where]
    e.data[T, 68] = where
    e.report["literals"].append([T, 68, where, word.hex(), digest(interval), e.alts[where]])
    upper = base.literal(e, e.objects[H].data(5)[16:32])
    for u, i, offsets in ((U, 3, (0, 16)), (T, 46, (0, 16, 32, 48)), (H, 5, (0, 16, 64, 80))):
        require(e.objects[u].names[i] == ".rodata.cst16", "merged section")
        for off in offsets:
            word = e.objects[u].data(i)[off:off+16]
            opts = [x.start()+e.rb for x in re.finditer(re.escape(word), e.ro) if (x.start()+e.rb)%16 == 0]
            if len(opts) == 1:
                chosen, = opts
            else:
                chosen, = [v for v in opts if empty < v < upper]
                e.alts[chosen] = [v for v in opts if v != chosen]
            e.more[u, i, off] = chosen
            e.report["merged"].append([u, i, off, word.hex(), chosen, opts])
    e.report["merged_bounds"] = [empty, upper]


def thread_local(e, tmp):
    e.jobs = [(U, 9, e.placed[U, 9])]
    prior.ctx.tls(e, tmp)
    obj = e.objects[U]
    (p, k, (s, _, _, _), add), = [r for r in obj.relocations(9) if r[1] == 22]
    require(e.definitions[s] == (C, 103, 0) and e.objects[C].data(103) == e.objects[prior.F].data(274),
            "identical context")
    right, wrong = e.tls[e.placed[U, 9], p]
    require(struct.unpack("<i", right[3:])[0] == e.task_tls and right != wrong, "context relaxation")
    e.relax[obj.data(9)[p-3:p+4]] = right[:3]
    e.more[C, 103, 0] = e.task_tls
    history = HERE.parent/"RE-002-node115-sysinfo-process-link/linked-comparison.json"
    prior_tls = json.loads(db.checked(history, KEYS))["tls"]
    seg, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    start, stop, align = (seg[k] for k in ("p_filesz", "p_memsz", "p_align"))
    require(prior_tls["segment"] == [start, stop, align], "TLS geometry")
    std = e.objects["std-0"]
    va = e.dispatch["panic"]["tls"]
    (p, k, (_, _, j, v), a), = std.relocations(651)
    require((k, j, v, a) == (23, 1252, 0, 0) and "LOCAL_PANIC_COUNT" in std.names[j], "panic counter")
    candidate = bytearray(std.data(651))
    trials = []
    for off in range(start, stop-std.sec[j][5]+1, std.sec[j][8]):
        struct.pack_into("<i", candidate, p, off-stop)
        trials.append([off, digest(candidate), candidate == base.expected(e, va)])
    require(trials == prior_tls["trials"], "all panic offsets")
    panic, = [off for off, _, ok in trials if ok]
    key = panic+std.sec[j][5]
    o = e.objects[R]
    (p, k, (s, _, _, _), a), = [r for r in o.relocations(12) if r[1] == 22]
    require(key == prior_tls["keys"] and "RandomState3new4KEYS" in s and
            e.definitions[s] == ("std-0", j+1, 0) and a == -4, "RandomState storage")
    word = o.data(12)[p-3:p+4]
    (tmp/"word").write_bytes(word)
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()) / \
        "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    loads = []
    for off in (key, key+8):
        asm = f"""
.section .tdata,"awT",@progbits
.balign {align}
.zero {start}
.section .tbss,"awT",@nobits
.zero {off-start}
.type state,@tls_object
state:
.zero {stop-off}
.text
.globl _start
_start:
.incbin "word"
.reloc _start+3,R_X86_64_GOTTPOFF,state-4
"""
        subprocess.run(["as", "--64", "-o", "tls.o"], input=asm, text=True, cwd=tmp, check=True)
        subprocess.run([linker, "-flavor", "gnu", "-pie", "tls.o", "-o", "linked"], cwd=tmp, check=True)
        elf = ELFFile(io.BytesIO((tmp/"linked").read_bytes()))
        check, = [s for s in elf.iter_segments() if s["p_type"] == "PT_TLS"]
        require(all(check[k] == seg[k] for k in ("p_filesz", "p_memsz", "p_align")), "same TLS model")
        load = elf.get_section_by_name(".text").data()
        require(len(load) == 7 and struct.unpack("<i", load[-4:])[0] == off-stop, "TLS field")
        loads.append(load)
    require(loads[0][:3] == loads[1][:3] and loads[0] != loads[1], "wrong TLS")
    e.relax[word] = loads[0][:3]
    e.more["std-0", j+1, 0] = key-stop
    e.alts[key-stop] = [key+8-stop]
    e.report["random_state"] = dict(previous=KEYS, witness=va, panic=panic, keys=key, trials=trials,
                                    input=word.hex(), outputs=[w.hex() for w in loads])


def link(e, u, i):
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
    fields = []
    for p, k, (s, _, j, v), a in obj.relocations(i):
        key = (u, j, v) if j else e.definitions.get(s)
        if key in e.more:
            require(k in (2, 22), "local constant or TLS")
            dest = e.more[key]
        elif s in e.special:
            require(k == 9, "external slot")
            dest = e.special[s]
        else:
            require(k in (2, 4, 9), "PC-relative relocation")
            dest = base.address(e, u, s, j, v, k)
        fields.append([p, k, base.url.symbol(s or obj.names[j]), dest, a])
    linked = ray.apply(e, raw, va, fields)
    require(linked == base.expected(e, va), "unmasked mismatch "+hex(va))
    controls = []
    for n, (p, k, _, dest, _) in enumerate(fields):
        trial = [r.copy() for r in fields]
        trial[n][3] += 8
        wrong = ray.apply(e, raw, va, trial)
        require(wrong != linked, "shifted destination")
        controls.append([p, digest(wrong), sum(a != b for a, b in zip(wrong, linked))])
    for value in sorted({r[3] for r in fields}):
        for other in e.alts.get(value, []):
            trial = [[p, k, s, other if d == value else d, a] for p, k, s, d, a in fields]
            wrong = ray.apply(e, raw, va, trial)
            require(wrong != linked, "alternate binding")
            e.report["alternatives"].append([va, u, i, value, other, digest(wrong),
                                              sum(a != b for a, b in zip(wrong, linked))])
    build = dict(unit=u, section_index=i, symbol=base.url.symbol(obj.names[i].removeprefix(".text.")),
                 fields=fields, controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
    return build, linked


def rebuild(args, tmp):
    e = load(args, tmp)
    place(e)
    writable(e)
    data(e)
    thread_local(e, tmp)
    calls = {e.placed[k]: k for k in JOBS}
    require(len(calls) == len(JOBS) and set(calls).isdisjoint(e.enter), "distinct caller IDs")
    records, image = [], bytearray()
    archive = {}
    for va, (u, i) in sorted(calls.items()):
        build, code = link(e, u, i)
        end = e.frames[va]["end"]
        archive[va] = code
        obj = e.objects[u]
        raw = obj.data(i)
        require(obj.sec[i][8] == 16 and len(code) == end-va, "method extent")
        name = build["symbol"]
        dep = next((kind for prefix, kind in (("_ZN4core", "rust-core"), ("_ZN5alloc", "rust-alloc"),
                                               ("_ZN3std", "rust-std")) if name.startswith(prefix)),
                   "vendored-crates")
        row = dict(start=va, end=end, length=len(code), fde=e.frames[va]["fde"], component="foundation",
                   dependency=dep, builds=[build], unlinked_sha256=digest(raw), sha256=digest(code),
                   offset=len(image), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code)))
        earlier = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
        if earlier:
            old, = earlier
            require((old["start"], old["end"], old["target_body_sha256"]) == (va, end, digest(code)) and
                    old["source"]["body_sha256"] == digest(raw) != digest(code), "old identity "+hex(va))
            row.update(id=old["id"], status="upgrade", prior_sha256=digest(raw),
                       component=old["component"], dependency=old["dependency"])
        else:
            row.update(id=f"node115-signal-registration-{va:x}", status="new")
        records.append(row)
        image.extend(code)

    # Rebuild every FDE in bracketing runs, including independently linked
    # duplicates and earlier bodies. The additional copies receive no credit.
    earlier = []
    for u, i in ((Z, 10), (W, 10), (U, 41), (T, 35)):
        va = e.placed[u, i]
        build, code = link(e, u, i)
        require(e.old[va]["source"]["body_sha256"] == digest(code) == e.old[va]["target_body_sha256"],
                "previous exact body")
        earlier.append([va, e.old[va]["id"], digest(code), build])
        archive[va] = code
    guard = db.checked(PREV/"linked-code.bin", e.prev["code_sha256"])
    for u, i in [(U, i) for i in UPPER if e.placed[U, i] in e.enter]:
        va = e.placed[u, i]
        r = e.enter[va]
        code = guard[r["offset"]:r["offset"]+e.frames[va]["end"]-va]
        require(code == base.expected(e, va) and digest(code) == r["sha256"], "prior guard")
        earlier.append([va, r["id"], digest(code), r["offset"]])
        archive[va] = code
    # The Error drop and task ID constructor are already exact.
    va = e.placed[U, 24]
    build, code = link(e, U, 24)
    require(e.old[va]["source"]["body_sha256"] == digest(code) == e.old[va]["target_body_sha256"],
            "prior I/O match")
    earlier.append([va, e.old[va]["id"], digest(code), build])
    archive[va] = code
    timer = json.loads(db.checked(prior.TIMER/"linked-comparison.json", prior.STATICS))
    image_sha = "d59248cf83cfe6e2f56536019c1c81901afcf5a4ce11b1cb61351920ae1a8263"
    row = timer["records"][0]
    va = e.placed[U, 56]
    code = db.checked(prior.TIMER/"linked-code.bin", image_sha)[:row["end"]-va]
    require(row["start"] == va and row["offset"] == 0 and row["unlinked_sha256"] == digest(e.objects[U].data(56))
            and code == base.expected(e, va) and e.old[va]["source"]["body_sha256"] == digest(code) == row["sha256"],
            "previous task ID")
    earlier.append([va, e.old[va]["id"], digest(code), image_sha])
    archive[va] = code
    groups = []
    for va, code in sorted(archive.items()):
        if not groups or groups[-1][1] != va:
            groups.append([va, va, bytearray(), []])
        first, _, packed, methods = groups[-1]
        methods.append(dict(start=va, end=va+len(code), offset=len(packed)))
        packed.extend(code)
        groups[-1][1] = (va+len(code)+15)&-16
    runs, text = [], bytearray()
    for first, stop, packed, methods in groups:
        require([r["start"] for r in methods] == sorted(v for v in e.frames if first <= v < stop), "complete FDEs")
        linked = base.codec.uw.z.align_text(tmp, methods, packed, first)
        require(linked == e.text[first-e.base:stop-e.base], "full run "+hex(first))
        runs.append(dict(first=first, stop=stop, offset=len(text), methods=len(methods),
                         bytes=len(linked), padding=len(linked)-len(packed), sha256=digest(linked)))
        text.extend(linked)
    e.report.update(records=records, helpers=e.helpers, runs=runs, previous=earlier, code_bytes=len(image),
                    code_sha256=digest(image), text_sha256=digest(text))
    return {"linked-code.bin": image, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(e.report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "latest", "target-dir", "crate", "snapshot", "signal", "early", "current"):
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
