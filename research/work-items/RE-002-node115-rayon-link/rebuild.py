"""Reconstruct the eight adjacent Rayon codegen units in Linux x86-64 node #115."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tarfile
import tempfile
import tomllib
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
RAND = HERE.parent/"RE-002-node115-rand-link"
if sha256((RAND/"rebuild.py").read_bytes()).hexdigest() != "b8d1300ca701e724b72bb82a1c77c80d633359140e9bc2bf12b59cc6f27325d1":
    raise ValueError("changed Rand proof")
rand = SimpleNamespace(**runpy.run_path(str(RAND/"rebuild.py")))
base, db, url, digest, require = rand.base, rand.db, rand.url, rand.digest, rand.require
REPORT = "96507921ab7423adf9a3c07dd4f67ca3e3503ef167ffce85d885ac198ca292b9"
LEDGER = "21d9d84e1eabe7f4dd96b059ab67c31e96e6d86d1d3be140bc7b575bf99a628c"
LOCK = "8b45d34599bca087699529bae3f730271f3434501f3167bdf109713507f6e94d"
EARLY = "bb3645777775317b652f3f865db538272fcc2cbe055f4ed627a5d21d2d92627b"
LIBSTD = "2f4c8945547a8487dd6a5bf38cd94167a3566876006b9abda7544ba9825b9a95"
FIRST, STOP = 0x5bbbb60, 0x5bc3d60
UNITS = tuple("rayon_core-"+str(n) for n in range(8))
A, B, C, D, E, F, G, H = UNITS
EP = "crossbeam_epoch-1"
SEQ = [
    [5, 9, 12, 19, 26, 29, 32, 34, 36, 39, 42, 44, 46, 49, 52, 55, 58, 61, 63, 66, 69, 72, 75, 78, 80, 83, 87],
    [5, 14, 16, 20, 23, 26, 29, 35, 32, 40],
    [3, 5, 8, 11, 14, 18, 21, 24, 27, 29, 31, 35],
    [5, 9, 12, 15, 19, 21, 28, 38, 40, 42, 45, 47],
    [3, 9, 11, 13, 18, 21, 27],
    [5, 9, 13, 16, 19, 22],
    [12, 15, 17, 20, 23, 26, 29, 31, 34, 37, 40, 43],
    [3, 6, 9, 12, 15, 18, 21, 24, 27, 30, 33, 36],
]
JOBS = [(u, i) for u, sections in zip(UNITS, SEQ) for i in sections]
JOBS.insert(JOBS.index((B, 5)), (E, 5))
JOBS.insert(JOBS.index((C, 3)), (E, 29))
RELRO = [
    (A, [91, 96, 98, 102, 105, 108, 110, 112, 114, 116, 118, 121, 125]),
    (C, [38, 40, 42, 44, 46, 48, 50]),
    (D, [52, 54, 56, 58, 63, 65, 67, 69, 71]),
    (E, [45, 47, 50]), (F, [26, 29, 31]), (G, [48, 50, 53, 58]), (H, [39]),
]


def archives(e, args):
    e.paths = {}
    for probe, checksum in [("probe", LOCK), ("earlier", EARLY)]:
        lock = tomllib.loads(db.checked(HERE/probe/"Cargo.lock", checksum).decode())
        for name in ("rayon", "rayon-core", "crossbeam-deque", "crossbeam-epoch", "crossbeam-utils"):
            pkg, = [p for p in lock["package"] if p["name"] == name]
            stem = name+"-"+pkg["version"]
            if stem in e.report["archives"]:
                require(e.report["archives"][stem]["sha256"] == pkg["checksum"], "same dependency")
                continue
            raw = db.checked(args.crate.parent/(stem+".crate"), pkg["checksum"])
            with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
                def read(path):
                    return tar.extractfile(stem+"/"+path).read()
                license = tomllib.loads(read("Cargo.toml").decode())["package"]["license"]
                require(license == "MIT OR Apache-2.0", "upstream license")
                for file in ("LICENSE-MIT", "LICENSE-APACHE"):
                    require(read(file) == (HERE/(name+"-"+file)).read_bytes(), "upstream notice")
                commit = json.loads(read(".cargo_vcs_info.json"))["git"]["sha1"]
                e.report["archives"][stem] = dict(sha256=digest(raw), license=license, commit=commit)
                for m in tar.getmembers():
                    if m.name.startswith(stem+"/src/") and m.name.endswith(".rs"):
                        e.paths[m.name] = tar.extractfile(m).read().splitlines()


def load(args):
    e = rand.parking.load(args)
    rand.parking.globals_and_slots(e)
    e.old = [r for r in json.loads(db.checked(args.latest, LEDGER))["windows"] if r["target"] == "node115"]
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=LOCK, earlier_sha256=EARLY, rand_sha256=REPORT, libstd_sha256=LIBSTD,
                    archives={}, locations=[], literals=[], tables=[], alternatives=[], slots={})
    e.rand = json.loads(db.checked(RAND/"linked-comparison.json", REPORT))
    e.openssl = {x: json.loads(db.checked(rand.packet(x)/"linked-comparison.json", rand.REPORTS[x]))
                 for x in ("openssl-error", "openssl-probe")}
    e.helpers, e.special = {}, {}
    archives(e, args)
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for u in (*UNITS, "crossbeam_epoch-0", EP, "crossbeam_deque-0", "panic_unwind-0", "control-2"):
        name, n = u.split("-")
        binary = "rayonepoch"
        if name == "control":
            binary, name = "rayonguard", "rayon_core"
        f, = sorted(d.glob(f"{binary}-*.{name}-*-cgu.{n}.rcgu.o.rcgu.o"))
        obj = e.objects[u] = db.Object(f.read_bytes())
        if binary == "rayonepoch":
            for s, _, i, v in obj.syms:
                if i and i < len(obj.names) and s:
                    e.definitions.setdefault(s, (u, i, v))
    starts = sorted(a for a in e.frames if FIRST <= a < STOP)
    require(len(starts) == len(JOBS) == 100, "complete unwind span")
    cursor = FIRST
    for (u, i), va in zip(JOBS, starts):
        obj = e.objects[u]
        require(obj.names[i].startswith(".text.") and obj.sec[i][8] == 16 and cursor == va, "source order")
        require(va+len(obj.data(i)) == e.frames[va]["end"], "extent")
        e.placed[u, i] = va
        cursor = (e.frames[va]["end"]+15) & -16
    require(cursor == STOP, "final aligned length")
    return e


def location(e, u, i, pos):
    obj = e.objects[u]
    size, line, col = struct.unpack_from("<QII", obj.data(i), 8)
    (p, k, (_, _, j, v), add), = obj.relocations(i)
    require((p, k) == (0, 1), "source pointer")
    path = obj.data(j)[v+add:v+add+size].decode()
    if not path.startswith("/rustc/"):
        source, = [s for s in e.paths if path.endswith("/"+s)]
        require(len(e.paths[source][line-1]) >= col, "source coordinate")
        path = "/home/ubuntu/hl/code_Mainnet/z_vendor/"+re.sub(r"-\d+\.\d+\.\d+/", "/", source, count=1)
    ptr = base.literal(e, path.encode())
    raw = struct.pack("<QQII", 0, len(path), line, col)
    options = [a for a, dest in e.relative.items() if dest == ptr and e.tables[a-e.tb:a-e.tb+24] == raw]
    require(pos in options, "adjacent location "+str((u, i)))
    e.data[u, i] = pos
    e.report["locations"].append([u, i, path, line, col, ptr, pos, options])


def tables(e):
    pos = max(row[6] for row in e.rand["locations"])+24
    path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/rayon/src/range.rs"
    require(e.relative[pos] == base.literal(e, path) and
            e.tables[pos-e.tb:pos-e.tb+24] == struct.pack("<QQII", 0, len(path), 286, 1), "first Rayon location")
    pos += 24
    for u, sections in RELRO:
        for i in sections:
            if (u, i) == (F, 29):
                e.data[F, 28] = e.relative[pos]
                rand.table(e, u, i, pos)
            elif len(e.objects[u].data(i)) == 24:
                location(e, u, i, pos)
            else:
                rand.table(e, u, i, pos)
            pos += len(e.objects[u].data(i))
    require(pos == 0x64bdc70, "end of contiguous location and vtable region")
    earlier = e.objects["control-2"]
    trials = []
    for i in (46, 48, 50):
        new_line = struct.unpack_from("<II", e.objects[C].data(i), 16)
        old_line = struct.unpack_from("<II", earlier.data(i), 16)
        require(old_line[0]+13 == new_line[0] and old_line[1] == new_line[1], "older epoch coordinate")
        slot = e.data[C, i]
        require(e.tables[slot-e.tb+16:slot-e.tb+24] != earlier.data(i)[16:], "earlier line rejected")
        trials.append([slot, i, old_line, new_line])
    e.report["earlier_epoch"] = trials


def constants(e):
    for items in [[(A, 101), (A, 120), (A, 123), (E, 52)],
                  [(D, 49), (D, 50), (D, 73), (D, 74), (D, 75), (D, 76), (D, 77),
                   (E, 43), (E, 49), (F, 28), (G, 46), (G, 52), (G, 57), (H, 42)]]:
        pos = base.literal(e, b"".join(e.objects[u].data(i) for u, i in items))
        for u, i in items:
            require(e.data.get((u, i), pos) == pos, "I/O error table")
            e.data[u, i] = pos
            pos += len(e.objects[u].data(i))
    # Exclude unaligned copies and an embedded fragment of a single merged format string.
    raw = e.objects[A].data(124)
    require(raw == b"kind" and e.objects[A].names[124] == ".rodata.cst4", "merged kind")
    aligned = [x.start()+e.rb for x in re.finditer(re.escape(raw), e.ro) if not (x.start()+e.rb)%4]
    chosen, = [x for x in aligned if x > e.openssl["openssl-probe"]["merge"]["bounds"][1]]
    e.data[A, 124] = chosen
    e.report["kind"] = dict(aligned=aligned, chosen=chosen)
    constants = e.openssl["openssl-error"]["literals"]["constants"]
    for i, j in [(212, 172), (213, 173), (214, 174), (219, 176), (220, 177), (224, 181), (225, 182)]:
        pos = constants[str(j)]
        raw = e.objects["core-0"].data(i)
        content, first = (e.tables, e.tb) if i == 225 else (e.ro, e.rb)
        require(raw == content[pos-first:pos-first+len(raw)], "core punctuation")
        e.data["core-0", i] = pos
    obj = e.objects["std-0"]
    (p, kind, (_, _, j, v), add), = obj.relocations(999)
    require((p, kind, v, add) == (0, 1, 0, 0), "I/O error string")
    addr = base.literal(e, obj.data(j))
    e.data["std-0", 999], = [a for a, dest in e.relative.items() if dest == addr and
                              e.tables[a-e.tb:a-e.tb+24] == obj.data(999)]


def jump_table(e):
    obj = e.objects[D]
    pos = e.data[D, 49]-len(obj.data(7))
    left = e.data[E, 52]+len(e.objects[E].data(52))
    require(pos == (left+3)&-4 and e.ro[left-e.rb:pos-e.rb] == bytes(pos-left), "jump table alignment")
    fields = []
    for p, k, (_, _, j, v), add in obj.relocations(7):
        require((p, k, j, v) == (len(fields)*4, 2, 5, 0), "relative case")
        fields.append((p, e.placed[D, 5], add))
    require(len(fields) == 126, "switch entries")
    linked = db.prior.apply_pc32(obj.data(7), pos, fields)
    require(linked == e.ro[pos-e.rb:pos-e.rb+len(linked)], "complete jump table")
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        shifted = fields.copy()
        shifted[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(obj.data(7), pos, shifted)
        require(wrong != linked, "shifted case")
        controls.append(digest(wrong))
    e.data[D, 7] = pos
    e.report["jump_table"] = dict(va=pos, fields=fields, controls=controls, sha256=digest(linked))
    return linked


def globals_and_sysroot(e):
    libdir = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    lib = libdir/"libstd-d1237ef7159db0a2.rlib"
    db.checked(lib, LIBSTD)
    raw = subprocess.check_output(["ar", "p", lib, "std-d1237ef7159db0a2.std.e28293b1aa0f68bd-cgu.0.rcgu.o"])
    std = e.objects["libstd"] = db.Object(raw)
    local = e.objects["std-0"]
    prior = {r["start"]: r for r in e.old}
    for i, va, token in [(520, 0x5c908b0, "ChildSpawnHooks3run"), (601, 0x5c9a340, "3env4__var"),
                         (641, 0x5c9d330, "available_parallelism"), (648, 0x5c9ee90, "run_spawn_hooks"),
                         (None, 0x5c9b900, "stdio7__eprint")]:
        r = prior[va]
        require(token in r["label"] and digest(base.expected(e, va)) == r["target_body_sha256"],
                "prior sysroot method")
        slot, = e.slots[va]
        if i is None:
            e.special[r["label"].split()[-1]] = slot
        else:
            require(token in local.names[i], "same helper")
            e.placed["std-0", i] = va
        e.report["slots"][token] = [va, slot, r["id"]]
    # The missing nine-byte thunk is bracketed by the previous and next
    # source text sections of the pinned standard-library archive.
    require("5alloc8rust_oom" in std.names[1317] and "5panic13resume_unwind" in std.names[1319] and
            "5panic19get_backtrace_style" in std.names[1321], "std panic order")
    prev, following = prior[0x5c9af00], prior[0x5c9af30]
    require("5alloc8rust_oom" in prev["label"] and "get_backtrace_style" in following["label"], "neighbors")
    choices = base.options(e, "libstd", 1319, True)
    va, = [x for x in choices if prev["end"] <= x < following["start"]]
    symbol = std.names[1319].removeprefix(".text.unlikely.")
    e.special[symbol], = e.slots[va]
    e.report["slots"]["resume_unwind"] = [va, e.special[symbol], choices]
    panic = e.objects["panic_unwind-0"]
    require(panic.names[12].endswith("___rust_panic_cleanup"), "cleanup source")
    va, = base.options(e, "panic_unwind-0", 12, True)
    symbol = panic.names[12].removeprefix(".text.")
    e.special[symbol], = e.slots[va]
    e.report["slots"]["panic_cleanup"] = [va, e.special[symbol], digest(panic.data(12))]
    for name, (va, slot, sha) in e.worker["jemalloc"].items():
        require(e.slots[va] == [slot] and digest(base.expected(e, va)) == sha, "jemalloc")
        e.special[name] = slot
    e.special.update(e.dispatch["got"])
    # A 24-byte stderr object precedes the confirmed EXITING_THREAD_ID.
    # Its alignment leaves exactly one eight-byte word for the intervening
    # byte globals between ThreadId's counter and stderr.
    end = e.openssl["openssl-probe"]["bss"]["layout"][0][2]
    require("ThreadId3new7COUNTER" in std.names[3460] and "stderr8INSTANCE" in std.names[3470] and
            "EXITING_THREAD_ID" in std.names[3471] and std.sec[3470][5] == 24 and
            "ThreadId3new7COUNTER" in local.names[1383] and local.sec[1383][5] == 8, "BSS layout")
    between = [std.sec[i][5] for i in range(3461, 3470) if std.names[i].startswith(".bss.")]
    require(between == [1, 1, 1] and end-24 in e.slots, "stderr slot and byte globals")
    e.data["std-0", 1383] = end-24-8-8
    hooks = e.report["slots"]["run_spawn_hooks"][1]
    bss = db.bounds(e.elf, ".bss")
    minimum, = [x for x in range(hooks-32, hooks, 8) if bss[0] <= e.relative.get(x, 0) < bss[1]]
    require("spawn_unchecked03MIN" in local.names[1255] and
            e.relative[minimum] == min(x for x in e.slots if e.rand["globals"]["bss"][-1] < x < end), "spawn slot")
    e.data["std-0", 1255] = minimum
    anchors = e.rand["globals"]
    (set_slot, init), (ptr_slot, registry) = anchors["got"][-2:]
    require([init, registry] == [anchors["data"][-1], anchors["bss"][-1]] and
            e.relative[set_slot] == init and e.relative[ptr_slot] == registry, "adjacent globals")
    obj = e.objects[A]
    require("THE_REGISTRY_SET" in obj.names[104] and "THE_REGISTRY" in obj.names[93] and
            "XorShift64Star3new7COUNTER" in obj.names[100] and
            obj.sec[93][5] == obj.sec[100][5] == 8 and obj.sec[104][5] == 4, "Rayon global types")
    data = e.elf.get_section_by_name(".data")
    pos = init-data["sh_addr"]
    require(data.data()[pos:pos+4] == obj.data(104), "Rayon Once")
    e.data[A, 93], e.data[A, 100], e.data[A, 104] = ptr_slot, registry+8, set_slot
    e.report["globals"] = dict(thread_counter=e.data["std-0", 1383], stderr=end-24, exit_id=end,
                               stack=[minimum, e.relative[minimum]], registry=[set_slot, init, ptr_slot, registry],
                               rng_counter=registry+8)


def tls(e, tmp):
    segment, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    start, stop, align = (segment[k] for k in ("p_filesz", "p_memsz", "p_align"))
    std = e.objects["std-0"]
    # A disjoint sysroot method has only one direct TPOFF32. Compare the
    # entire body with each aligned source slot, independently of Rayon.
    va = e.dispatch["panic"]["tls"]
    (p, kind, (_, _, j, v), add), = std.relocations(651)
    require((kind, j, v, add) == (23, 1252, 0, 0) and "LOCAL_PANIC_COUNT" in std.names[j], "panic counter")
    tests = []
    for off in range(start, stop-std.sec[j][5]+1, std.sec[j][8]):
        source = bytearray(std.data(651))
        struct.pack_into("<i", source, p, off-stop)
        tests.append([off, digest(source), source == base.expected(e, va)])
    chosen, = [x for x, _, ok in tests if ok]
    latch = e.rand["globals"]["tls"][1]+16
    obj = e.objects[A]
    require("LOCK_LATCH" in obj.names[107] and "WORKER_THREAD_STATE" in obj.names[127] and
            obj.sec[107][5] == 16 and obj.sec[127][5] == 8 and
            chosen == latch+16+8+std.sec[1250][5]+std.sec[1251][5], "worker between confirmed TLS fields")
    e.offsets = {("std-0", j): chosen-stop, (A, 127): latch+16-stop}
    # Regenerate each distinct instruction relaxation in a minimal PIE.
    source_words = set()
    for u, i in JOBS:
        o = e.objects[u]
        for pos, k, _, delta in o.relocations(i):
            if k == 22:
                require(delta == -4, "GOTTPOFF addend")
                source_words.add(o.data(i)[pos-3:pos+4])
    require(len(source_words) == 3, "GOTTPOFF variants")
    words = sorted(source_words)
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()) / \
             "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    (tmp/"loads").write_bytes(b"".join(words))
    e.relax = {}
    controls = []
    for off in (latch+16, latch+24):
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
.incbin "loads"
"""
        for n in range(len(words)):
            asm += f".reloc _start+{7*n+3},R_X86_64_GOTTPOFF,state-4\n"
        subprocess.run(["as", "--64", "-o", "tls.o"], input=asm, text=True, cwd=tmp, check=True)
        subprocess.run([linker, "-flavor", "gnu", "-pie", "tls.o", "-o", "linked"], cwd=tmp, check=True)
        out = ELFFile(io.BytesIO((tmp/"linked").read_bytes()))
        seg, = [s for s in out.iter_segments() if s["p_type"] == "PT_TLS"]
        require(all(seg[k] == segment[k] for k in ("p_filesz", "p_memsz", "p_align")), "same TLS geometry")
        text = out.get_section_by_name(".text").data()
        for n, raw in enumerate(words):
            relaxed = text[7*n:7*n+7]
            require(relaxed[3:] == struct.pack("<i", off-stop), "relaxed offset")
            require(e.relax.setdefault(raw, relaxed[:3]) == relaxed[:3], "same relaxed prefix")
            controls.append([raw.hex(), off, relaxed.hex()])
    e.report["tls"] = dict(first=start, stop=stop, panic=chosen, witness=va, worker=latch+16,
                          trials=tests, relaxed=controls)


def fields_for(e, u, i):
    obj = e.objects[u]
    out = []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        key = (u, j, v) if j else e.definitions.get(s)
        require(k in (2, 4, 9, 22, 23), "known source field")
        if k in (22, 23):
            require(key and key[2] == 0, "TLS symbol")
            dest = e.offsets[key[:2]]
        elif s in e.special:
            require(k == 9, "GOT binding")
            dest = e.special[s]
        else:
            dest = base.address(e, u, s, j, v, k)
        out.append([p, k, url.symbol(s or obj.names[j]), dest, add])
    return out


def apply(e, raw, va, fields):
    code = bytearray(raw)
    for p, k, _, dest, add in fields:
        require(code[p:p+4] == bytes(4), "empty source field")
        if k == 22:
            code[p-3:p] = e.relax[raw[p-3:p+4]]
            value = dest
        elif k == 23:
            value = dest+add
        else:
            value = dest+add-va-p
        struct.pack_into("<i", code, p, value)
    return bytes(code)


def crossbeam(e):
    obj = e.objects[EP]
    require("COLLECTOR" in obj.names[43] and "HANDLE" in obj.names[42] and obj.sec[42][5] == 16,
            "Crossbeam storage")
    section = e.elf.get_section_by_name(".data")
    data = section.data()
    addresses = [section["sh_addr"]+x for x in range(0, len(data), obj.sec[43][8]) if data[x:x+16] == obj.data(43)]
    first, stop = (e.report["tls"][k] for k in ("first", "stop"))
    offsets = list(range(first, stop-obj.sec[42][5]+1, obj.sec[42][8]))
    require(len(addresses) == 73 and len(offsets) == 203, "complete placement spaces")
    # Enumerate the full product independently for both TLS consumers.
    # The storage initializer has no TLS fields and uses all .data choices.
    outcomes = []
    hashes = bytearray()
    sources = [(E, 11), (C, 14), (C, 24)]
    for u, i in sources:
        start, va = len(hashes), e.placed[u, i]
        target = base.expected(e, va)
        raw = e.objects[u].data(i)
        matches = []
        for addr in addresses:
            e.data[EP, 43] = addr
            e.offsets[EP, 42] = first-stop
            fields = fields_for(e, u, i)
            tls_fields = [f for f in fields if f[1] == 22]
            require(len(tls_fields) == (0 if u == E else 2), "TLS consumers")
            for off in offsets if tls_fields else [None]:
                for field in tls_fields:
                    field[3] = off-stop
                code = apply(e, raw, va, fields)
                hashes += sha256(code).digest()
                if code == target:
                    matches.append([addr, off])
        require(len(matches) == 1, "unique complete comparison")
        outcomes.append(dict(va=va, offset=start, trials=(len(hashes)-start)//32, match=matches[0]))
    # Hold each method out. No method selects its own field.
    for n, row in enumerate(outcomes):
        others = [r["match"] for j, r in enumerate(outcomes) if j != n]
        addr, = {a for a, _ in others}
        off, = {x for _, x in others if x is not None}
        require(row["match"] == [addr, off if n else None], "disjoint confirmations")
    e.data[EP, 43], e.offsets[EP, 42] = addr, off-stop
    e.report["crossbeam"] = dict(addresses=addresses, offsets=offsets, outcomes=outcomes,
                                 collector=addr, handle=off, array_sha256=digest(hashes))
    return hashes


def dependency(u, i, name):
    if name.startswith("_ZN4core"):
        return "rust-core"
    if name.startswith("_ZN5alloc"):
        return "rust-alloc"
    if name.startswith("_ZN3std") or (u, i) in ((E, 3), (H, 36)):
        return "rust-std"
    return "vendored-crates"


def link(e, u, i):
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
    fields = fields_for(e, u, i)
    linked = apply(e, raw, va, fields)
    require(linked == base.expected(e, va), "complete FDE "+hex(va))
    controls = []
    for n, (p, _, _, _, _) in enumerate(fields):
        moved = [x.copy() for x in fields]
        moved[n][3] += 1
        wrong = apply(e, raw, va, moved)
        require(wrong != linked, "shifted field")
        controls.append([p, digest(wrong)])
    require(controls, "at least one relocation")
    alternatives = []
    for _, _, _, _, _, _, pos, choices in e.report["locations"]:
        if any(x[3] == pos for x in fields):
            alternatives.extend((pos, other) for other in choices if other != pos)
    if (u, i) == (A, 78):
        selected = e.report["kind"]["chosen"]
        alternatives.extend((selected, x) for x in e.report["kind"]["aligned"] if x != selected)
    if (u, i) == (E, 5):
        addr, selected, choices = e.report["slots"]["resume_unwind"]
        alternatives.extend((selected, e.slots[x][0]) for x in choices if x != addr)
    for field in fields:
        if field[1] in (22, 23):
            alternatives.extend((field[3], field[3]+d) for d in (-8, 8))
    for selected, other in sorted(set(alternatives)):
        alt = [[p, k, s, other if d == selected else d, add] for p, k, s, d, add in fields]
        wrong = apply(e, raw, va, alt)
        require(wrong != linked, "alternate placement")
        e.report["alternatives"].append([va, selected, other, digest(wrong)])
    symbol = url.symbol(obj.names[i].removeprefix(".text.").removeprefix("unlikely."))
    build = dict(unit=u, section_index=i, symbol=symbol, fields=fields, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation",
                dependency=dependency(u, i, symbol), builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked


def rebuild(args, tmp):
    e = load(args)
    tables(e)
    constants(e)
    jump = jump_table(e)
    globals_and_sysroot(e)
    tls(e, tmp)
    trials = crossbeam(e)
    rows, existing, linked = [], [], {}
    data, text = bytearray(), bytearray()
    for u, i in JOBS:
        row, code = link(e, u, i)
        va = row["start"]
        end = e.frames[va]["end"]
        linked[va] = code
        matches = [r for r in e.old if r["start"] < end and r["end"] > va]
        if matches:
            prior, = matches
            require(prior["start"] == va and prior["end"] == end and prior["target_body_sha256"] == digest(code),
                    "ledger interval")
            row.update(id=prior["id"], length=end-va, component=prior["component"], dependency=prior["dependency"],
                       prior_sha256=prior["source"]["body_sha256"])
            if row["prior_sha256"] == row["sha256"]:
                existing.append(row)
                continue
            require(row["prior_sha256"] == row["unlinked_sha256"], "old section "+hex(va))
            row["status"] = "upgrade"
        else:
            label = "rayon"
            row.update(id=f"node115-{label}-{va:x}", end=end, status="new")
        row["offset"] = len(data)
        data.extend(code)
        rows.append(row)
    require(len(existing) == 7 and len(rows) == 93, "earlier exact sections")
    runs = []
    for first, stop in [(FIRST, STOP)]:
        layout, joined = [], bytearray()
        for va in sorted(x for x in e.frames if first <= x < stop):
            end = e.frames[va]["end"]
            require(len(linked[va]) == end-va and not va%16, "adjacent FDE")
            layout.append(dict(start=va, end=end, offset=len(joined)))
            joined.extend(linked[va])
        block = base.codec.uw.z.align_text(tmp, layout, joined, first)
        require(block == e.text[first-e.base:stop-e.base], "aligned text")
        runs.append(dict(first=first, stop=stop, methods=len(layout), offset=len(text), bytes=len(block),
                         padding=len(block)-len(joined), sha256=digest(block)))
        text.extend(block)
    report = e.report
    report.update(helpers=e.helpers, records=rows, previously_covered=existing, runs=runs,
                  code_bytes=len(data), code_sha256=digest(data), text_sha256=digest(text))
    return {"linked-code.bin": data, "jump-table.bin": jump, "trial-hashes.bin": trials, "linked-text.bin": text,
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
