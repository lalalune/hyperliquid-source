"""Compare OpenSSL discovery, once_cell and adjacent sysroot FDEs on Linux x86-64 node 115."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
import tempfile
import tomllib
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
CONN = HERE.parent/"RE-002-node115-openssl-connector-link"
SCRIPT = CONN/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "40eca8d3f4b5eb9954918d465df09d24553835d013d42f484bf1a8f2e35d4f12":
    raise ValueError("changed OpenSSL verifier")
co = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
base, db, require, digest = co.base, co.db, co.require, co.digest
PRIOR = "976e8337d511cbb829dc856b78e6076df52d5c303aca47842e6af639873a6bfb"
TIMER = "fbccd20257ae79f60182d38f521671737ace055c51d07ec1897f6044995f9588"
BINDINGS = "e323b8882258c6c5cbb6dd5661f8c5165c4568cc20898860b25998fba32b9951"
LEDGER = "109edad0cab970589937dc7f3b3384dd306269816920e0270199c1e5605c2489"
LOCK = "b33f75116956bfcedc5089890cbe8298f4b49401cd17f36d8f739a229d0269e2"
ALT = "962ae8e82c8c313b63616f65de87bc7538f0f76ea549bd2fc412971869198110"
LIBSTD = "2f4c8945547a8487dd6a5bf38cd94167a3566876006b9abda7544ba9825b9a95"
STD_OBJ = "ed7c4fbd4b8f6874e87861bbd8c887d53a71384bad51eb78e2e0bc157ff9e87b"
A, P, Q, M, Z, O = "openssl-1cgu", "cert-probe", "control", "cert-std", "libstd", "ssl_once_cell-0"
JOBS = [(O, 3, 0x5baaef0), (O, 5, 0x5baafe0), (A, 15, 0x5badef0),
        (P, 3, 0x5bae120), (P, 6, 0x5bae2a0), (P, 9, 0x5baead0), (P, 12, 0x5baeb50),
        (P, 14, 0x5baeb70), (P, 17, 0x5baec40), (M, 210, 0x5c78cd0), (M, 523, 0x5c9c810),
        (Z, 1414, 0x5c9cfe0), (M, 527, 0x5c9d130), (M, 538, 0x5c9f780), (M, 553, 0x5ca0c00),
        (M, 721, 0x5cad670)]


def load(args):
    e = co.load(args)
    co.tables(e)
    co.data(e)
    co.switches(e)
    co.init(e)
    prior = json.loads(db.checked(CONN/"linked-comparison.json", PRIOR))
    require(prior["tables"] == e.report["tables"] and prior["init"] == e.report["init"], "connector anchors")
    e.old = [r for r in json.loads(db.checked(args.latest, LEDGER))["windows"] if r["target"] == "node115"]
    e.proof = dict(target_sha256=db.prior.TARGET, registry_sha256=LEDGER, base_registry_sha256=base.REGISTRY,
                   connector_sha256=PRIOR, timer_sha256=TIMER, bindings_sha256=BINDINGS,
                   lock_sha256=LOCK, control_lock_sha256=ALT, libstd_sha256=LIBSTD, std_object_sha256=STD_OBJ,
                   archives=e.report["archives"], alternatives=[])
    for probe, checksum in (("probe", LOCK), ("control", ALT)):
        lock = tomllib.loads(db.checked(HERE/probe/"Cargo.lock", checksum).decode())
        pkg, = [x for x in lock["package"] if x["name"] == "openssl-probe"]
        stem = pkg["name"]+"-"+pkg["version"]
        raw = db.checked(args.crate.parent/(stem+".crate"), pkg["checksum"])
        e.proof["archives"][stem] = digest(raw)
        with tarfile.open(fileobj=io.BytesIO(raw)) as ar:
            for name in ("LICENSE-MIT", "LICENSE-APACHE"):
                require(ar.extractfile(stem+"/"+name).read() == (HERE/name).read_bytes(), name)
    deps = args.ssl_dir/"x86_64-unknown-linux-gnu/release/deps"
    for u, prefix, crate in ((A, "altguard", "openssl"), (P, "certprobe5", "openssl_probe"),
                             (Q, "certprobe", "openssl_probe"), (M, "certprobe5", "std")):
        objects = {f.read_bytes() for f in deps.glob(f"{prefix}-*.{crate}-*.rcgu.o.rcgu.o")}
        raw, = objects
        obj = e.objects[u] = db.Object(raw)
        for sym, _, j, v in obj.syms:
            if sym and j and j < len(obj.names):
                e.definitions.setdefault(sym, (u, j, v))
    root = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    lib = root/"libstd-d1237ef7159db0a2.rlib"
    db.checked(lib, LIBSTD)
    raw = subprocess.check_output(["ar", "p", lib, "std-d1237ef7159db0a2.std.e28293b1aa0f68bd-cgu.0.rcgu.o"])
    require(digest(raw) == STD_OBJ, "sysroot source object")
    e.objects[Z] = db.Object(raw)
    for u, i, va in JOBS:
        require(len(e.objects[u].data(i)) == e.frames[va]["end"]-va, "whole FDE")
        if (u, i) != (O, 5):
            require(va in base.options(e, u, i), "source shape "+hex(va))
        e.placed[u, i] = va
    e.report.update(locations=[], literals=[], swaps=[])
    e.helpers = {}
    return e


def certificate_data(e):
    o, alt = e.objects[P], e.objects[Q]
    pos = co.location(e, P, 48)
    table = o.data(35)
    va = pos-len(table)
    require(e.data[co.K, 15]+40 == va and len(table) == 16*16 and
            e.tables[va-e.tb:pos-e.tb] == table, "directory table")
    dirs = []
    for n, (p, k, (_, _, j, v), add) in enumerate(o.relocations(35)):
        require(k == 1 and p == 16*n and not v, "path pointer")
        length = struct.unpack_from("<Q", table, p+8)[0]
        path = o.data(j)[add:add+length]
        ptr = e.relative[va+p]
        require(path == e.ro[ptr-e.rb:ptr-e.rb+length] and len(path) == length, "certificate directory")
        dirs.append([p, j, add, ptr, path.decode()])
    require(len(dirs) == 16 and dirs[-1][-1] == "/boot/system/data/ssl", "Haiku directory")
    e.data[P, 35] = va
    pos = base.literal(e, b"".join(o.data(i) for i in range(37, 47)))
    for i in range(37, 47):
        e.data[P, i] = pos
        pos += len(o.data(i))
    e.proof["directories"] = dict(va=va, sha256=digest(table), entries=dirs)
    # 0.1.6 conditionally compiles the last two directories. Preserve
    # the source-size and non-relocation differences for this control.
    negatives = []
    for i, j in ((3, 3), (6, 8)):
        source = alt.data(j)
        target = base.expected(e, e.placed[P, i])
        omitted = {k for p, _, _, _ in alt.relocations(j) for k in range(p, p+4)}
        diff = [k for k, (x, y) in enumerate(zip(source, target)) if x != y and k not in omitted]
        require(diff and (i == 3 or len(source) == len(target)), "control differs")
        negatives.append(dict(section=j, source_sha256=digest(source), bytes=len(source),
                              target_sha256=digest(target), target_bytes=len(target), nonfield_differences=diff))
    require(len(alt.data(35)) == 14*16 and len(alt.relocations(35)) == 14, "control directories")
    e.proof["probe_016_control"] = dict(directories=14, sha256=digest(alt.data(35)), differences=negatives)
    # Bound the .cst8 pool using unique eight-byte words in two independent
    # objects. The five raw little-endian ones in the broader region include
    # words inside larger mergeable elements.
    tok = e.objects["tokio-10"]
    require(tok.names[113] == o.names[21] == e.objects[O].names[10] == ".rodata.cst8", "cst8")
    left = base.literal(e, tok.data(113)[8:16])
    right = max(ptr for _, j, _, ptr, _ in dirs if j == 21)
    require(left % 8 == right % 8 == 0 and right-left < 4096, "compact word pool")
    merged = []
    for unit, i, v in ((O, 10, 0), (P, 21, 24)):
        raw = e.objects[unit].data(i)[v:v+8]
        broad = [x for x in range(0x455000, 0x459d00, 8) if e.ro[x-e.rb:x-e.rb+8] == raw]
        addr, = [a for a in broad if left <= a <= right]
        e.extra[unit, i, v] = addr
        merged.append([unit, i, v, raw.hex(), broad, addr])
    e.proof["merge"] = dict(bounds=[left, right], entries=merged)
    # This standard I/O error value has one RELATIVE pointer to its string,
    # with a matching length and ErrorKind.
    for u, i in ((M, 792), ("std-0", 999)):
        obj = e.objects[u]
        (p, kind, (_, _, j, v), add), = obj.relocations(i)
        require((p, kind, v, add) == (0, 1, 0, 0), "error string")
        string = base.literal(e, obj.data(j))
        value = obj.data(i)
        where, = [a for a, dest in e.relative.items() if dest == string and
                  e.tables[a-e.tb:a-e.tb+len(value)] == value]
        e.data[u, i] = where
    require(e.data[M, 792] == where, "same NUL error")
    e.proof["nul"] = [string, where, digest(value)]
    # The cert-only build retains the correct metadata helper.
    require(e.objects["std-0"].names[628] == e.objects[M].names[523] and
            base.options(e, M, 523, True) == [e.placed[M, 523]], "metadata symbol")
    e.placed["std-0", 628] = e.placed[M, 523]


def formatter(e):
    obj, other = e.objects[A], e.objects[co.D]
    # Same local u8 Debug specialization in both OpenSSL objects.
    addr = e.placed[co.D, 3]
    require(obj.data(17) == other.data(3) and addr in base.options(e, A, 17) and
            e.relative[e.data[co.A, 38]+24] == e.placed[A, 15], "NulError formatting vtable")
    e.placed[A, 17] = addr
    core = e.objects[co.J]
    first = base.literal(e, b"".join(core.data(i) for i in range(208, 216)))
    for i in range(208, 216):
        if (co.J, i) in e.data:
            require(e.data[co.J, i] == first, "prior punctuation")
        e.data[co.J, i] = first
        first += len(core.data(i))
    e.data[co.J, 222] = e.data[co.J, 220]+1
    e.data[co.J, 249] = e.ssl["literals"]["constants"]["206"]
    marks = []
    for i in (209, 215, 222, 249):
        a = e.data[co.J, i]
        raw = core.data(i)
        require(e.ro[a-e.rb:a-e.rb+len(raw)] == raw, "punctuation")
        marks.append([i, a, raw.hex()])
    e.proof["formatter"] = dict(vtable=e.data[co.A, 38], helper=addr, punctuation=marks,
                               larger_cgu_build_bytes=len(other.data(7)), other_sha256=digest(other.data(7)))


def sysroot(e):
    path = HERE.parent/"RE-002-node115-sysroot-shared-bindings-link/linked-comparison.json"
    witness, = [r for r in json.loads(db.checked(path, BINDINGS))["records"] if r["id"] == "node115-std-5c9d130"]
    use = witness["references"][0]
    std = e.objects[Z]
    # Reconstruct a disjoint complete method for every candidate lock address.
    # Only cross-check the earlier report after this independent selection.
    for j in (1039, 529):
        name = e.objects[M].names[j].split(".", 2)[2].removeprefix("unlikely.")
        e.data[M, j] = e.dispatch["got"][name]
    limit = e.relative[e.data[M, 1039]]
    lower = limit-256
    require(db.bounds(e.elf, ".bss")[0] <= lower and limit < db.bounds(e.elf, ".bss")[1], "bounded BSS")
    src = e.objects[M].data(527)
    anchor = e.placed[M, 527]
    trials = []
    for x in range(lower, limit, std.sec[3472][8]):
        e.data[M, 1105] = x
        fields, _ = co.fields_for(e, M, 527)
        linked = db.prior.apply_pc32(src, anchor, fields)
        trials.append([x, digest(linked), linked == base.expected(e, anchor)])
    lock, = [x for x, _, ok in trials if ok]
    require(use["key"][2] == std.names[3472] and use["choices"] == [lock] and
            digest(base.expected(e, anchor)) == witness["sha256"], "backtrace LOCK")
    # Both libstd and the Tokio ThinLTO object have the same five
    # consecutive BSS inputs. Anchor the second at the disjoint lock.
    items = [3471, 3472, 3474, 3478, 3483]
    bss = [i for i in range(items[0], items[-1]+1) if std.names[i].startswith(".bss.")]
    require(bss == items, "adjacent BSS statics")
    other = e.objects["std-0"]
    sequence = [i for i in range(1390, 1402) if other.names[i].startswith(".bss.")]
    require([other.names[i] for i in sequence] == [std.names[i] for i in items], "runtime BSS order")
    pos = lock-std.sec[3471][5]
    layout = []
    for i, j in zip(items, sequence):
        n = std.names[i]
        size, align = std.sec[i][5], std.sec[i][8]
        require(std.sec[i][1] == 8 and size == other.sec[j][5] and align == other.sec[j][8] and
                not pos % align and pos >= db.bounds(e.elf, ".bss")[0], "BSS size and alignment")
        e.data[Z, i] = pos
        if i != 3478:
            k = e.objects[M].names.index(n)
            e.data[M, k] = pos
        layout.append([i, j, pos, size, align, n])
        pos += size
    require(e.data[M, 1105] == lock, "layout anchor")
    e.proof["bss"] = dict(anchor=witness["id"], lock=lock, layout=layout, bounds=[lower, limit], trials=trials)
    # RSh is the byte-slice constructor. Reuse its independently checked
    # overload order from the connector, and reject the str overload.
    addr, other = e.report["cstring"]
    alloc = e.objects["alloc-0"]
    require("CString3newRSh" in alloc.names[42] and
            base.options(e, "alloc-0", 42, True) == [addr[0], other[0]], "CStr helper")
    e.placed["alloc-0", 42] = other[0]


def once(e):
    timer = HERE.parent/"RE-002-node115-tokio-timer-link/linked-comparison.json"
    methods = json.loads(db.checked(timer, TIMER))["records"]
    symbol = e.objects[O].relocations(3)[-1][2][0]
    uses = [[r["start"], field[3]] for r in methods for build in r["builds"]
            for field in build["fields"] if field[1] == 9 and field[2] == symbol]
    slot, = {x for _, x in uses}
    helper = e.relative[slot]
    require(symbol.endswith("13assert_failedjjEB4_") and helper in base.options(e, co.J, 3, True) and
            e.slots[helper] == [slot], "assertion helper")
    e.placed[co.J, 3] = helper
    e.placed["std-0", 636] = e.worker["tls"]["init_current"]
    a, b = (co.location(e, O, j) for j in (12, 14))
    require(a+24 == b and b+24 == e.data[co.A, 36], "two adjacent once_cell locations")
    o = e.objects[O]
    start = e.placed[O, 5]
    require(e.report["once"][1] == start, "prior Once FDE")
    src = o.data(7)
    va = e.data[co.A, 43]-len(src)
    fields = []
    for n, (p, k, (_, _, j, v), add) in enumerate(o.relocations(7)):
        require((p, k, j, v) == (4*n, 2, 5, 0) and 0 <= add-p < len(o.data(5)), "internal case")
        fields.append((p, start, add))
    code = db.prior.apply_pc32(src, va, fields)
    require(code == e.ro[va-e.rb:va-e.rb+len(src)] and len(fields) == 4 and not va%4, "once_cell jump table")
    shifts = []
    for n, (p, dest, add) in enumerate(fields):
        wrong = fields.copy()
        wrong[n] = p, dest+1, add
        result = db.prior.apply_pc32(src, va, wrong)
        require(result != code, "case shift")
        shifts.append([p, digest(result)])
    e.data[O, 7] = va
    e.proof["assertion"] = dict(uses=uses, slot=slot, helper=helper)
    e.proof["jump_table"] = dict(address=va, fields=fields, controls=shifts, sha256=digest(code))
    return code


def tls(e, tmp):
    obj = e.objects[O]
    first, second, *rest = obj.relocations(5)
    require([(p, k, add) for p, k, _, add in (first, second)] == [(34, 19, -4), (42, 4, -4)] and
            e.definitions[first[2][0]] == ("std-0", 1294, 0) and second[2][0] == "__tls_get_addr",
            "CURRENT TLSGD pair")
    src = obj.data(5)
    (tmp/"pair").write_bytes(src[30:46])
    segment, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    offset = e.worker["tls"]["std_current"]
    require([x for x, _, ok in e.worker["tls"]["prefix_trials"] if ok] == [offset], "worker TLS witness")
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()) / \
             "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    results = []
    for value in (offset, offset+8):
        asm = f"""
.section .tdata,"awT",@progbits
.balign {segment["p_align"]}
.zero {segment["p_filesz"]}
.section .tbss,"awT",@nobits
.zero {value-segment["p_filesz"]}
.type current,@tls_object
current:
.zero {segment["p_memsz"]-value}
.text
.globl _start
_start:
.incbin "pair"
.reloc _start+4,R_X86_64_TLSGD,current-4
.reloc _start+12,R_X86_64_PLT32,__tls_get_addr-4
.globl __tls_get_addr
__tls_get_addr:
ret
"""
        subprocess.run(["as", "--64", "-o", "tls.o"], input=asm, text=True, cwd=tmp, check=True)
        subprocess.run([linker, "-flavor", "gnu", "-pie", "tls.o", "-o", "linked"], cwd=tmp, check=True)
        elf = ELFFile(io.BytesIO((tmp/"linked").read_bytes()))
        other, = [s for s in elf.iter_segments() if s["p_type"] == "PT_TLS"]
        require(all(other[k] == segment[k] for k in ("p_align", "p_filesz", "p_memsz")), "TLS geometry")
        field = elf.get_section_by_name(".text").data()[:16]
        require(int.from_bytes(field[-4:], "little", signed=True) == value-segment["p_memsz"], "TLS offset")
        results.append(src[:30]+field+src[46:])

    # The two TLS relocations have been consumed by the real linker.
    class Relaxed:
        names = obj.names

        def data(self, i):
            return results[0] if i == 5 else obj.data(i)

        def relocations(self, i):
            return rest if i == 5 else obj.relocations(i)

    e.objects[O] = Relaxed()
    fields, _ = co.fields_for(e, O, 5)
    va = e.placed[O, 5]
    wrong = db.prior.apply_pc32(results[1], va, fields)
    require(wrong != base.expected(e, va), "alternate ID thread slot")
    e.proof["tls"] = dict(current=offset, before=src[30:46].hex(), relaxed=results[0][30:46].hex(),
                          alternate=results[1][30:46].hex(), control_sha256=digest(wrong))
    return src


def alternate(e, u, i, selected, replacement):
    va = e.placed[u, i]
    fields, _ = co.fields_for(e, u, i)
    raw = e.objects[u].data(i)
    trial = [(p, replacement if x == selected else x, add) for p, x, add in fields]
    wrong = db.prior.apply_pc32(raw, va, trial)
    require(fields != trial and wrong != base.expected(e, va), "alternate placement")
    e.proof["alternatives"].append([va, selected, replacement, digest(wrong)])


def rebuild(args, tmp):
    e = load(args)
    certificate_data(e)
    formatter(e)
    sysroot(e)
    table = once(e)
    source = tls(e, tmp)
    # Retain predictions that would result from removing or inserting
    # neighboring BSS words, changing the once_cell constant or using
    # another shape-equivalent formatting helper.
    for u, i, j, step in ((Z, 1414, 3471, 8), (M, 538, 1106, 1), (M, 553, 1110, -1)):
        x = e.data[u, j]
        alternate(e, u, i, x, x+step)
    _, _, _, _, opts, chosen = e.proof["merge"]["entries"][0]
    for x in opts:
        if x != chosen:
            alternate(e, O, 3, chosen, x)
    require(0x5bb1090 in base.options(e, A, 17), "same-shape u8 Debug alternate")
    alternate(e, A, 15, e.placed[A, 17], 0x5bb1090)
    rows, existing, data = [], [], bytearray()
    linked = {}
    for u, i, va in JOBS:
        row, code = co.link(e, u, i)
        linked[va] = code
        end = e.frames[va]["end"]
        if (u, i) == (O, 5):
            row.update(unlinked_sha256=digest(source), before_raw_equal_bytes=sum(a == b for a, b in zip(source, code)))
            row["builds"][0].update(tls_relaxation=True, tls_fields=[[34, 19, "CURRENT", -4],
                                                                    [42, 4, "__tls_get_addr", -4]])
        prior = [x for x in e.old if x["start"] < end and x["end"] > va]
        if prior:
            old, = prior
            require(old["start"] == va and old["end"] == end and old["target_body_sha256"] == digest(code),
                    "prior interval")
            row.update(id=old["id"], length=end-va, component=old["component"], dependency=old["dependency"],
                       prior_sha256=old["source"]["body_sha256"])
            if row["prior_sha256"] == row["sha256"]:
                existing.append(row)
                continue
            require(row["prior_sha256"] == row["unlinked_sha256"], "prior input "+hex(va))
            row["status"] = "upgrade"
        else:
            if u == A or (u == P and i in (12, 17)):
                row["dependency"] = "rust-core"
            row.update(id=f"node115-openssl-probe-{va:x}", end=end, status="new")
        row["offset"] = len(data)
        data.extend(code)
        rows.append(row)
    require([r["start"] for r in existing] == [0x5baeb70, 0x5c9d130, 0x5cad670], "rechecked rows")
    # Link both contiguous runs from the combined source sections,
    # including the already credited connector methods and linker gaps.
    for n in (0, 3, 4, 5):
        for u, i in co.RUNS[n][2]:
            r, body = co.link(e, u, i)
            require(r["start"] not in linked, "disjoint intervals")
            linked[r["start"]] = body
    text, runs = bytearray(), []
    for first, stop in ((0x5baaef0, 0x5bac890), (0x5bad960, 0x5baecd0)):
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
    report = e.proof
    report.update(locations=e.report["locations"], literals=e.report["literals"], helpers=e.helpers,
                  swaps=e.report["swaps"], records=rows, previously_covered=existing, runs=runs,
                  code_bytes=len(data), code_sha256=digest(data), text_sha256=digest(text))
    return {"linked-code.bin": data, "linked-text.bin": text, "jump-table.bin": table,
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "latest", "target-dir", "ssl-dir", "crate"):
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
