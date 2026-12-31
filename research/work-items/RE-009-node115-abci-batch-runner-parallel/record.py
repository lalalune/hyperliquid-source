"""Static RE-009 comparison of the third batch runner of #115 and of the parallel code under all three runners."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[2] / "research/work-items"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ITEMS / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


prior = load("maintenance", "RE-009-node115-abci-maintenance-thread/record.py")
runner = load("batch_runner", "RE-009-node115-abci-batch-runner/record.py")
base, require, sha = prior.base, prior.require, prior.sha
# The source is the committed probe of the first two runners, unchanged.
SOURCE = ITEMS / "RE-009-node115-abci-batch-runner/probe/run.rs"
SECOND = "    black_box(Engine::run as Run<'b, SECOND>);\n"
ENTRY = "pub fn entry<'b>() {\n"

# layout: (units, padding modules as (functions, statements), both engine types, {#115 body: symbol token})
LAYOUTS = {
    "most": (10, ((2, 20), (2, 60)), False, {
        0x22D9C50: "_$LT$rayon..iter..collect..consumer..CollectReducer$u20$as$u20$rayon..iter..plumbing..Reducer$LT",
        0x22F9CB0: "core3ptr72drop_in_place$LT$alloc..vec..Vec$LT$$LP$run..Outcome$C$usize$RP$$GT$$GT$",
        0x2304B30: "core3ptr123drop_in_place$LT$alloc..vec..in_place_drop..InPlaceDstDataSrcBufDrop$LT$$LP$run..Outc",
        0x231B820: "alloc3vec16in_place_collect18from_iter_in_place",
        0x231FDA0: "rayon4iter8plumbing8Producer9fold_with",
        0x2775050: "core3ptr72drop_in_place$LT$alloc..vec..Vec$LT$$LP$run..Outcome$C$usize$RP$$GT$$GT$",
        0x277E160: "core3ptr81drop_in_place$LT$$LP$$RF$run..Batch$C$alloc..vec..Vec$LT$run..Checked$GT$$RP$$GT$",
        0x27872C0: "alloc3vec9into_iter21IntoIter$LT$T$C$A$GT$32forget_allocation_drop_remaining",
        0x28235C0: "_$LT$alloc..vec..into_iter..IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
        0x28260E0: "_$LT$alloc..vec..into_iter..IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
        0x2828F90: "_$LT$alloc..vec..into_iter..IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
        0x29E4650: "core3ptr797drop_in_place$LT$rayon_core..job..StackJob$LT$rayon_core..latch..SpinLatch$C$rayon_co",
        0x29E7940: "core3ptr144drop_in_place$LT$rayon..vec..Drain$LT$$LP$$RF$run..Batch$C$alloc..vec..Vec$LT$core..r",
        0x29E7FF0: "_$LT$rayon..vec..DrainProducer$LT$T$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
        0x29E8E80: "core3ptr1257drop_in_place$LT$rayon_core..join..join_context$LT$rayon..iter..plumbing..bridge_pro",
        0x29EB3D0: "core3ptr150drop_in_place$LT$core..cell..UnsafeCell$LT$rayon_core..job..JobResult$LT$rayon..iter.",
        0x29EC270: "core3ptr1885drop_in_place$LT$rayon_core..job..StackJob$LT$rayon_core..latch..SpinLatch$C$rayon_c",
        0x29EC350: "core3ptr1948drop_in_place$LT$rayon_core..job..StackJob$LT$rayon_core..latch..LatchRef$LT$rayon_c",
        0x29ED2F0: "core3ptr196drop_in_place$LT$rayon_core..job..JobResult$LT$$LP$rayon..iter..collect..consumer..Co",
        0x2A02C40: "_$LT$rayon..vec..SliceDrain$LT$T$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
        0x2A02CF0: "_$LT$rayon..vec..SliceDrain$LT$T$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
        0x4E64050: "core5slice4sort6shared5pivot11median3_rec",
        0x4F31A40: "core3ptr1229drop_in_place$LT$rayon_core..join..join_context$LT$rayon..iter..plumbing..bridge_pro",
        0x4F31FC0: "core3ptr1728drop_in_place$LT$rayon_core..job..StackJob$LT$rayon_core..latch..LatchRef$LT$rayon_c",
        0x4F333E0: "core3ptr196drop_in_place$LT$rayon_core..job..JobResult$LT$$LP$rayon..iter..collect..consumer..Co",
        0x5446140: "rayon_core3job25StackJob$LT$L$C$F$C$R$GT$10run_inline",
        0x5446670: "rayon_core3job25StackJob$LT$L$C$F$C$R$GT$10run_inline",
        0x5448440: "rayon_core3job25StackJob$LT$L$C$F$C$R$GT$11into_result",
        0x5448B60: "rayon_core3job25StackJob$LT$L$C$F$C$R$GT$11into_result",
        0x5448CE0: "rayon_core3job25StackJob$LT$L$C$F$C$R$GT$11into_result",
        0x5627530: "core3ptr797drop_in_place$LT$rayon_core..job..StackJob$LT$rayon_core..latch..SpinLatch$C$rayon_co",
        0x562C460: "core3ptr56drop_in_place$LT$alloc..vec..Vec$LT$run..Checked$GT$$GT$",
        0x562C890: "core3ptr1229drop_in_place$LT$rayon_core..join..join_context$LT$rayon..iter..plumbing..bridge_pro",
        0x562EE20: "core3ptr1515drop_in_place$LT$core..cell..UnsafeCell$LT$core..option..Option$LT$rayon_core..regis",
        0x562F460: "core3ptr150drop_in_place$LT$core..cell..UnsafeCell$LT$rayon_core..job..JobResult$LT$rayon..iter.",
        0x5634100: "core3ptr196drop_in_place$LT$rayon_core..job..JobResult$LT$$LP$rayon..iter..collect..consumer..Co",
        0x594EB80: "core3ptr56drop_in_place$LT$alloc..vec..Vec$LT$run..Checked$GT$$GT$",
        0x5A41FC0: "core3ptr797drop_in_place$LT$rayon_core..job..StackJob$LT$rayon_core..latch..SpinLatch$C$rayon_co",
        0x5A49990: "core3ptr150drop_in_place$LT$core..cell..UnsafeCell$LT$rayon_core..job..JobResult$LT$rayon..iter.",
        0x5A49D20: "core3ptr1665drop_in_place$LT$rayon_core..job..StackJob$LT$rayon_core..latch..SpinLatch$C$rayon_c",
        0x5A4DB90: "core3ptr196drop_in_place$LT$rayon_core..job..JobResult$LT$$LP$rayon..iter..collect..consumer..Co",
    }),
    "drops": (3, ((2, 150),), True, {
        0x2308370: "core3ptr178drop_in_place$LT$alloc..vec..in_place_drop..InPlaceDstDataSrcBufDrop$LT$$LP$$RF$run..",
        0x231B9C0: "alloc3vec16in_place_collect108_$LT$impl$u20$alloc..vec..spec_from_iter..SpecFromIter$LT$T$C$I$GT",
        0x2777F90: "core3ptr102drop_in_place$LT$alloc..vec..in_place_drop..InPlaceDrop$LT$alloc..vec..Vec$LT$run..Ou",
        0x295D2E0: "rayon_core8registry8Registry15in_worker_cross",
        0x29E7D40: "core3ptr1229drop_in_place$LT$rayon_core..join..join_context$LT$rayon..iter..plumbing..bridge_pro",
        0x29F23A0: "core3ptr491drop_in_place$LT$rayon..iter..plumbing..bridge_producer_consumer..helper$LT$rayon..it",
        0x2A6DA20: "_$LT$$LT$rayon..iter..zip..Zip$LT$A$C$B$GT$$u20$as$u20$rayon..iter..IndexedParallelIterator$GT$.",
        0x5ADFB30: "_$LT$rayon..iter..collect..consumer..CollectReducer$u20$as$u20$rayon..iter..plumbing..Reducer$LT",
    }),
    "folders": (2, ((4, 20), (4, 60)), True, {
        0x5629670: "core3ptr859drop_in_place$LT$rayon_core..job..StackJob$LT$rayon_core..latch..SpinLatch$C$rayon_co",
        0x57C3A60: "_$LT$$LT$rayon..iter..zip..Zip$LT$A$C$B$GT$$u20$as$u20$rayon..iter..IndexedParallelIterator$GT$.",
        0x57C3BC0: "_$LT$$LT$rayon..iter..zip..Zip$LT$A$C$B$GT$$u20$as$u20$rayon..iter..IndexedParallelIterator$GT$.",
        0x5ADF8C0: "_$LT$rayon..iter..collect..consumer..CollectReducer$u20$as$u20$rayon..iter..plumbing..Reducer$LT",
    }),
    "drive": (4, (), True, {
        0x2A03EB0: "_$LT$rayon..vec..IntoIter$LT$T$GT$$u20$as$u20$rayon..iter..ParallelIterator$GT$15drive_unindexed",
    }),
    "run": (5, ((1, 20), (4, 20)), False, {
        0x22ED710: "run23Engine$LT$_$C$_$C$_$GT$3run",
    }),
    "collect": (3, ((1, 150),), False, {
        0x2CCDBF0: "rayon4iter7collect21collect_with_consumer",
    }),
    "reduce": (3, (), True, {
        0x22D9B30: "_$LT$rayon..iter..collect..consumer..CollectReducer$u20$as$u20$rayon..iter..plumbing..Reducer$LT",
    }),
    "cold": (1, (), False, {
        0x29EB890: "core3ptr1665drop_in_place$LT$rayon_core..job..StackJob$LT$rayon_core..latch..SpinLatch$C$rayon_c",
        0x29EBE20: "core3ptr1728drop_in_place$LT$rayon_core..job..StackJob$LT$rayon_core..latch..LatchRef$LT$rayon_c",
    }),
}
# Direct callees and function pointers without a record here: #115 address and symbol token.
CODE = {
    0x22FC7F0: "core3ptr94drop_in_place$LT$alloc..vec..Vec$LT$core..result..Result$LT$$LP$$RP$$C$run..Status$GT$",
    0x2305400: "core3ptr56drop_in_place$LT$alloc..vec..Vec$LT$run..Checked$GT$$GT$",
    0x2305640: "core3ptr142drop_in_place$LT$alloc..vec..Vec$LT$$LP$$RF$run..Batch$C$alloc..vec..Vec$LT$core..res",
    0x2307010: "core3ptr206drop_in_place$LT$rayon..iter..map..MapFolder$LT$rayon..iter..collect..consumer..Colle",
    0x2307D60: "core3ptr104drop_in_place$LT$alloc..vec..Vec$LT$$LP$$RF$run..Batch$C$alloc..vec..Vec$LT$run..Chec",
    0x2307ED0: "core3ptr134drop_in_place$LT$rayon..iter..collect..consumer..CollectResult$LT$$LP$$RF$run..Batch$",
    0x2308120: "core3ptr32drop_in_place$LT$run..Status$GT$",
    0x230F410: "core3ptr33drop_in_place$LT$run..Outcome$GT$",
    0x231E050: "alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle",
    0x231F720: "rayon4iter8plumbing6Folder12consume_iter",
    0x233C080: "_$LT$rayon..iter..collect..consumer..CollectResult$LT$T$GT$$u20$as$u20$core..ops..drop..Drop$GT$",
    0x233C100: "_$LT$rayon..iter..collect..consumer..CollectResult$LT$T$GT$$u20$as$u20$core..ops..drop..Drop$GT$",
    0x24726C0: "_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$",
    0x2705280: "_$LT$alloc..vec..into_iter..IntoIter$LT$T$C$A$GT$$u20$as$u20$core..iter..traits..iterator..Itera",
    0x2706500: "_$LT$alloc..vec..into_iter..IntoIter$LT$T$C$A$GT$$u20$as$u20$core..iter..traits..iterator..Itera",
    0x277E390: "core3ptr32drop_in_place$LT$run..Status$GT$",
    0x2781F30: "core3ptr33drop_in_place$LT$run..Outcome$GT$",
    0x29E6A60: "core3ptr119drop_in_place$LT$$LP$$RF$run..Batch$C$alloc..vec..Vec$LT$core..result..Result$LT$$LP$",
    0x29E7C90: "core3ptr147drop_in_place$LT$rayon..vec..IntoIter$LT$$LP$$RF$run..Batch$C$alloc..vec..Vec$LT$core",
    0x29EAB00: "core3ptr238drop_in_place$LT$rayon..iter..enumerate..EnumerateProducer$LT$rayon..iter..zip..ZipPr",
    0x29EC3C0: "core3ptr32drop_in_place$LT$run..Status$GT$",
    0x29EFD80: "core3ptr322drop_in_place$LT$core..cell..UnsafeCell$LT$rayon_core..job..JobResult$LT$$LP$rayon..i",
    0x29FA980: "rayon4iter8plumbing24bridge_producer_consumer6helper",
    0x29FB9E0: "rayon4iter8plumbing24bridge_producer_consumer6helper",
    0x2CA0A90: "core3ptr401drop_in_place$LT$rayon..iter..collect..special_extend$LT$rayon..iter..map..Map$LT$ray",
    0x5630410: "core3ptr198drop_in_place$LT$core..cell..UnsafeCell$LT$rayon_core..job..JobResult$LT$rayon..iter.",
    0x5B0C670: "core3ptr94drop_in_place$LT$alloc..vec..Vec$LT$core..result..Result$LT$$LP$$RP$$C$run..Status$GT$",
    0x5B16EF0: "core3ptr56drop_in_place$LT$alloc..vec..Vec$LT$run..Checked$GT$$GT$",
    0x5B192D0: "core3ptr86drop_in_place$LT$rayon..iter..collect..consumer..CollectResult$LT$run..Checked$GT$$GT$",
    0x5B1A720: "core3ptr238drop_in_place$LT$rayon..iter..enumerate..EnumerateProducer$LT$rayon..iter..zip..ZipPr",
    0x5B1AA00: "core3ptr134drop_in_place$LT$rayon..iter..collect..consumer..CollectResult$LT$$LP$$RF$run..Batch$",
    0x5B1B250: "core3ptr32drop_in_place$LT$run..Status$GT$",
    0x5B35F80: "rayon4iter8plumbing24bridge_producer_consumer6helper",
    0x5B3C230: "rayon4iter8plumbing24bridge_producer_consumer6helper",
    0x5B54F40: "_$LT$rayon..vec..DrainProducer$LT$T$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
    0x5B6D0B0: "_$LT$rayon..iter..collect..consumer..CollectResult$LT$T$GT$$u20$as$u20$core..ops..drop..Drop$GT$",
    0x5BBD780: "core3ops8function6FnOnce9call_once",
    0x5BBFE20: "crossbeam_deque5deque17Injector$LT$T$GT$4push",
    0x5C842E0: "MNtNtNtNtCsjrHSEGnQ3l9_3std3sys3pal4unix4timeNtB2_8Timespec3now",
    0x2A116C0: "StackJob$LT$L$C$F$C$R$GT$$u20$as$u20$rayon_core..job..Job$GT$7execute",
}
GOT = {
    0x64DF480: (0x6355830, "_rjem_malloc"),
    0x64DF490: (0x141E251, "NtCslNYArtu3iFV_5alloc5alloc18handle_alloc_error"),
    0x64DF498: (0x141E264, "NtCslNYArtu3iFV_5alloc7raw_vec12handle_error"),
    0x64DF4A0: (0x635DE30, "_rjem_sdallocx"),
    0x64DF4C0: (0x1680CAB, "NtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup"),
    0x64DF520: (0x1681DA0, "NtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow"),
    0x64DF570: (0x16817E0, "NtNtCsgEmfK2I1SDS_4core5slice5index16slice_index_fail"),
    0x64DF588: (0x635A7A0, "_rjem_realloc"),
    0x64DF6B8: (0x1680E80, "NtCsgEmfK2I1SDS_4core9panicking9panic_fmt"),
    0x64DF6C8: (0x1689420, "Xsi_NtNtNtCsgEmfK2I1SDS_4core3fmt3num3impjNtB9_7Display3fmt"),
    0x64DF730: (0x1680E60, "NtCsgEmfK2I1SDS_4core9panicking5panic"),
    0x64DF830: (0x1680C10, "NtCsgEmfK2I1SDS_4core6option13unwrap_failed"),
    0x64DF848: (0x1681E40, "NtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_sub_overflow"),
    0x64E4E70: (0x5BBC210, "rayon_core8registry15global_registry"),
    0x64E6CA0: (0x5BBEBC0, "rayon_core6unwind16resume_unwinding"),
    0x64E6CA8: (0x5BC0D90, "rayon_core5sleep5Sleep16wake_any_threads"),
    0x64E6CB0: (0x5BBBB60, "rayon_core8registry12WorkerThread15wait_until_cold"),
}
IMPORTED = {"memcpy", "memmove"}
# Windows of other packets. They are compared here to bind the calls.
REGISTERED = {0x22F9CB0, 0x2775050, 0x29E8E80, 0x4F31A40, 0x562C890}
# Copies that share a compiled body with a record here but call other copies of its callees. They take no credit.
COPIES = {0x5627530, 0x5A41FC0, 0x562F460, 0x5A49990, 0x4F333E0, 0x5634100, 0x5A4DB90, 0x5446670, 0x57C3BC0}
TEXT = {0x44E728, 0x5EAEE4, 0x60166F, 0x6021B1, 0x928C8C}


def padding(index, functions, statements):
    """Code of no meaning. It only moves the borders of the code generation units."""
    rows = []
    for i in range(functions):
        lines = " ".join("a[(a[%d] ^ k).wrapping_mul(%d) as usize %% 64] = a[%d].rotate_left((a[%d] %% 63) as u32) ^ %d;" % (
            q % 64, 2 * q + 3, (q * 7 + i) % 64, q * 5 % 64, q * i + 1) for q in range(statements))
        rows.append("#[inline(never)] pub fn p%d(a: &mut [u64; 64], k: u64) { %s }" % (i, lines))
    return "pub mod fil%d { %s pub const P: [fn(&mut [u64; 64], u64); %d] = [%s]; }\n" % (
        index, " ".join(rows), functions, ",".join("p%d" % i for i in range(functions)))


def source(layout, changes=()):
    _, modules, both, _ = LAYOUTS[layout]
    text = SOURCE.read_text()
    for old, new in changes:
        require(old in text, old)
        text = text.replace(old, new)
    require(text.count(SECOND) == text.count(ENTRY) == 1, "entry")
    if not both:
        text = text.replace(SECOND, "")
    text = text.replace(ENTRY, ENTRY + "".join("    black_box(fil%d::P);\n" % i for i in range(len(modules))))
    return text + "".join(padding(i, *m) for i, m in enumerate(modules))


def rustc(out, layout, deps, changes=()):
    shutil.rmtree(out, ignore_errors=True)
    (out / "thread").mkdir(parents=True)
    (out / "run.rs").write_text(source(layout, changes))
    extern = []
    for name in ("rayon", "tikv_jemallocator"):
        path, = deps.glob("lib%s-*.rlib" % name)
        extern += ["--extern", "%s=%s" % (name, path)]
    subprocess.run([*base.BASE, "-Clto=thin", "-Ccodegen-units=%d" % LAYOUTS[layout][0], "-Csave-temps", "--crate-type=staticlib",
                    "-L", "dependency=%s" % deps, *extern, "--out-dir", out / "thread", out / "run.rs"], cwd=base.ROOT, check=True)
    return prior.load(out)


def stable(symbol):
    """Symbol without its hashes, which depend on the path of the checkout."""
    return re.sub(r"17h[0-9a-f]{16}E$|[0-9a-f]{32}", "", symbol.split(".llvm.")[0])


def crate_path(path):
    """Crates are vendored in another directory in #115, so compare from the crate name on."""
    return re.sub(r"^.*/(rayon(?:-core)?)(?:-[0-9.]+)?/src/", r"\1/src/", path)


def bind_constant(target, objects, unit, field, va):
    obj, index, value = prior.data(objects, unit[0], *field[3:])
    raw = obj.read(index)[value:]
    if va in TEXT:
        sizes = {s[5] for s, name in zip(obj.symbols, obj.names) if name == field[3] and s[3] == index}
        require(len(sizes) == 1 and 0 not in sizes, (hex(va), sizes))
        size, = sizes
        require(raw[:size] == target.read(va, size), hex(va))
        return dict(constant=raw[:size].decode("latin-1"))
    (_, add, _, at, start), = [f for p, *f in prior.fields(obj, index) if p == value]
    size, *place = struct.unpack("<QII", raw[8:24] if len(raw) >= 24 else b"")
    path = obj.read(at)[start + add:start + add + size].decode()
    size, *native = struct.unpack("<QII", target.read(va + 8, 16))
    full = target.read(target.relative[va], size).decode()
    require(place == native and crate_path(path) == crate_path(full), (hex(va), path, place, full, native))
    return dict(location="%s:%d:%d" % (full, *native))


def bind(target, plt, glob, objects, start, unit, owner):
    """Resolve each field to its #115 destination and check what is there."""
    native, links, bodies = target.body(start), [], {}
    for other in objects:
        for u in prior.functions([other]):
            bodies.setdefault(u[1], []).append(u)
    for pos, kind, add, ref, *place in unit[3]:
        va = start + pos - add + int.from_bytes(native[pos:pos + 4], "little", signed=True)
        row = dict(offset=pos, kind=kind, source_symbol=stable(ref), effective_va=hex(va))
        if kind == 9 and va in GOT:
            dest, token = GOT[va]
            require(target.relative[va] == dest and token in ref, row)
            row["destination"] = hex(dest)
        elif kind == 9:
            require(ref in IMPORTED and glob[va] == ref, row)
            row["import"] = ref
        elif va in owner or va in CODE:
            same = bodies.get(ref.removeprefix(".text."), [])
            row["callee_body_equal"] = any(prior.qualifies(u[2], target.body(va), u[3]) for u in same) if same else None
            # LLVM folds equal bodies, so the symbol may name another type if the body itself is the one at this address.
            require((owner.get(va) or CODE[va]) in ref or row["callee_body_equal"], row)
        elif kind == 2:
            row.update(bind_constant(target, objects, unit, (pos, kind, add, ref, *place), va))
        else:
            require(ref == "_Unwind_Resume" and plt[va] == ref, row)
        links.append(row)
    return links


NOW = "let start = Instant::now();"
TREE = "BTreeSet<User> = BTreeSet::new()"
CONTROLS = (
    ("no start time", "run", 0x22ED710, [(NOW, "let start: Instant = unsafe { std::mem::zeroed() };")]),
    ("refused users in a vector", "run", 0x22ED710, [
        (TREE, "Refused = Refused(Vec::new())"),
        ("#[unsafe(no_mangle)]", "struct Refused(Vec<User>);\nimpl Refused { fn insert(&mut self, user: User) { self.0.push(user) } }\n#[unsafe(no_mangle)]")]),
    ("first pass on one thread", "run", 0x22ED710, [("groups.into_par_iter().map(|g|", "groups.into_iter().map(|g|")]),
    ("success tag one lower", "most", 0x28260E0, [("= 0x1a1,", "= 0x1a0,")]),
    ("sixteen-byte index", "most", 0x28235C0, [
        ("let mut done: Vec<(Outcome, usize)>", "let mut done: Vec<(Outcome, u128)>"),
        ("(Outcome { reply, user }, index)", "(Outcome { reply, user }, index as u128)")]),
)


def controls(out, deps, target):
    made = []
    for label, layout, start, changes in CONTROLS:
        every = list(prior.functions(rustc(out / "control", layout, deps, changes)))
        token, native = LAYOUTS[layout][3][start], target.body(start)
        sizes = sorted({len(u[2]) for u in every if token in u[1]})
        require(sizes and not any(prior.qualifies(u[2], native, u[3]) for u in every), label)
        made.append(dict(control=label, start=hex(start), native_bytes=len(native), body_bytes=sizes))
        print("rejected", made[-1])
    return made


def audit(out, deps, write):
    target = prior.Target()
    print("node #115", sha(target.data))
    plt, glob, found = prior.imports(target), base.globs(target), base.callers(target)
    owner = {a: token for *_, roles in LAYOUTS.values() for a, token in roles.items()}
    blob, records = bytearray(), []
    for layout, (*_, roles) in LAYOUTS.items():
        objects = rustc(out / layout, layout, deps)
        every = list(prior.functions(objects))
        for start, token in roles.items():
            native = target.body(start)
            hits = {}
            for u in every:
                if token in u[1] and prior.qualifies(u[2], native, u[3]):
                    hits.setdefault(u[2], u)
            require(len(hits) == 1, (layout, hex(start), len(hits)))
            unit, = hits.values()
            body, relocs = unit[2], prior.rows(unit[3])
            result = prior.compare(body, native, relocs)
            links = bind(target, plt, glob, objects, start, unit, owner)
            at = blob.find(body)
            if at < 0:
                at = len(blob)
                blob += body
            records.append(dict(layout=layout, symbol=stable(unit[1]), start=start, end=start + len(native), target_body_sha256=sha(native),
                                source_offset=at, source_length=len(body), source_body_sha256=sha(body), relocations=relocs, links=links,
                                comparison=result, direct_callers=[hex(c) for c in sorted(found.get(start, ()))]))
            print(layout, hex(start), len(native), "%d/%d" % (result["equal_non_relocation_bytes"], result["non_relocation_bytes"]),
                  len(links), "bound", stable(unit[1])[:90])
    parts = dict(records=[r for r in records if r["start"] not in REGISTERED | COPIES],
                 other_copies=[r for r in records if r["start"] in COPIES],
                 already_registered=[r for r in records if r["start"] in REGISTERED])
    credited = {}
    for r in parts["records"]:
        links = [f.get("destination") or f["effective_va"] for f in r["links"]]
        require(credited.setdefault(r["source_offset"], links) == links, hex(r["start"]))
    for name, rows in parts.items():
        print(name, len(rows), "bodies", sum(r["end"] - r["start"] for r in rows), "bytes")
    result = dict(target_sha256=sha(target.data), source_sha256=sha(SOURCE.read_bytes()), **parts, controls=controls(out, deps, target))
    for name, content in (("bodies.bin", bytes(blob)), ("compiled.json", (json.dumps(result, indent=1, sort_keys=True) + "\n").encode())):
        if write:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, name)
        print(name, sha(content))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    runner.dependencies(dest / "deps")
    audit(dest, dest / "deps/release/deps", args.write)
