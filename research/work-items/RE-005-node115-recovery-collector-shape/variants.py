"""Rebuild source-shape variants of the #115 collector at 0x3713300 and compare instructions.

Static only: reads the pinned ELF, disassembles with objdump and compiles
independent Rust with rustc 1.95.0. Nothing from the captured binary runs.
Rust lifetimes are written with @ here and expanded to apostrophes at build time.
Variants: prior-option-callee is the earlier packet shape (while-let over and_then,
callee returns Option<Item>); map-item-inlined has the callee return Item so the
419 test is the Option<Item> niche of Map::next; rayon-consume-iter is the same as
the separate generic instance consume_iter::<Map<slice::Iter<Signed>, &F>>.
"""
import difflib, hashlib, itertools, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ELF = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3713300, 0x3713523
RUSTC = ["rustc", "+1.95.0", "--edition=2021", "-Coverflow-checks=yes", "--cap-lints=allow",
         "--crate-type=lib", "--emit=obj"]
sys.path.insert(0, str(ROOT / "research/work-items/RE-010-node115-action-recovery-collector"))
from check import tags  # 418-variant error enum generator from the earlier packet

PRELUDE = """use std::mem::MaybeUninit;
type Address = [u8; 20];
pub type Item = Result<Address, Error>;
include!("tags.rs");
/**/ #[repr(C, align(16))] pub struct Record { index: usize, opaque: [u8; 88] }
extern "Rust" { fn release(e: &mut Error); fn ext(a: &[u64; 30], c: u8, x: &Context, s: &[u64; 9], o: &mut MaybeUninit<Item>); }
impl Drop for Error { fn drop(&mut self) { unsafe { release(self) } } }
/**/ #[repr(C)] pub struct Signed { expiry: Option<u64>, action: [u64; 30], signature: [u64; 9], nonce: u64, vault: Option<Address>, frontend: bool }
const _: () = assert!(std::mem::size_of::<Signed>() == 360 && std::mem::offset_of!(Signed, action) == 16
    && std::mem::offset_of!(Signed, signature) == 256 && std::mem::offset_of!(Signed, nonce) == 328
    && std::mem::offset_of!(Signed, vault) == 336 && std::mem::size_of::<Item>() == 112);
CONTEXT
const _: () = assert!(std::mem::offset_of!(Context, nonce) == 16 && std::mem::offset_of!(Context, vault) == 24);
"""
CONTEXT = "/**/ #[repr(C)] pub struct Context { expiry: Option<u64>, nonce: u64, vault: Option<Address> }"
CALLEE_ITEM = """
/**/ #[inline(never)] fn process(a: &[u64; 30], c: u8, x: Context, s: &[u64; 9]) -> Item {
    let mut o = MaybeUninit::uninit();
    unsafe { ext(a, c, &x, s, &mut o); o.assume_init() }
}
"""
CALLEE_OPTION = """
/**/ #[inline(never)] fn process(a: &[u64; 30], c: u8, x: Context, s: &[u64; 9]) -> Option<Item> {
    let mut o = MaybeUninit::uninit();
    unsafe { ext(a, c, &x, s, &mut o); if a[0] == 419 { None } else { Some(o.assume_init()) } }
}
"""
RAYON = """
pub struct SendPtr<T>(*mut T);
pub struct CollectResult<@c, T> { start: SendPtr<T>, total_len: usize, initialized_len: usize, _p: std::marker::PhantomData<&@c mut &@c mut [T]> }
impl<@c, T> CollectResult<@c, T> {
    fn consume(mut self, item: T) -> Self {
        assert!(self.initialized_len < self.total_len, "too many values pushed to consumer");
        unsafe { self.start.0.add(self.initialized_len).write(item); self.initialized_len += 1; }
        self
    }
    fn full(&self) -> bool { false }
    INLINE fn consume_iter<I: IntoIterator<Item = T>>(mut self, iter: I) -> Self {
        for item in iter { self = self.consume(item); if self.full() { break; } }
        self
    }
}
impl<@c, T> Drop for CollectResult<@c, T> {
    fn drop(&mut self) { unsafe { std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(self.start.0, self.initialized_len)); } }
}
pub type Sink<@a> = CollectResult<@a, Item>;
"""
CTX = "Context { LIT } "
VARIANTS = dict()
VARIANTS["prior-option-callee"] = (CALLEE_OPTION, "", "batch", """
pub struct Work<@a> { items: std::slice::Iter<@a, Signed>, chain: &@a &@a u8 }
/**/ #[no_mangle] pub fn batch<@a>(mut sink: Sink<@a>, job: Work<@_>) -> Sink<@a> {
    let mut items = job.items; let chain = job.chain;
    while let Some(r) = items.next().and_then(|a| process(&a.action, **chain, CTX, &a.signature)) { sink = sink.consume(r); }
    sink
}
""")
VARIANTS["map-item-inlined"] = (CALLEE_ITEM, "", "batch", """
pub struct Work<@a> { items: std::slice::Iter<@a, Signed>, chain: &@a &@a u8 }
/**/ #[no_mangle] pub fn batch<@a>(sink: Sink<@a>, job: Work<@_>) -> Sink<@a> {
    let chain = job.chain; sink.consume_iter(job.items.map(|a| process(&a.action, **chain, CTX, &a.signature)))
}
""")
VARIANTS["rayon-consume-iter"] = (CALLEE_ITEM, "/**/ #[inline(never)]", "consume_iter", """
/**/ #[no_mangle] pub fn batch<@a>(sink: Sink<@a>, items: &@a [Signed], chain: u8) -> Sink<@a> {
    let f = |a: &Signed| process(&a.action, chain, CTX, &a.signature); sink.consume_iter(items.iter().map(&f))
}
""")
FLAGS = [("opt3", ["-Copt-level=3"]), ("opt2", ["-Copt-level=2"]),
         ("opt3-v2", ["-Copt-level=3", "-Ctarget-cpu=x86-64-v2"]),
         ("opt3-cgu1-debug2", ["-Copt-level=3", "-Ccodegen-units=1", "-Cdebuginfo=2"])]


def norm(text):
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*[0-9a-f]+:\t(.*)$", line)
        if not m:
            continue
        ins = re.sub(r"\s+", " ", re.sub(r"\s*[<\x23].*$", "", m.group(1)).strip())
        ins = re.sub(r"^(call|j[a-z]+) +[0-9a-f]+$", r"\1 X", ins)  # mask: direct branch/call targets
        ins = re.sub(r"rip\+0x[0-9a-f]+", "rip+X", ins)             # mask: rip displacements
        ins = re.sub(r"^call QWORD PTR \[rip\+X\]$", "call X", ins)  # mask: GOT vs direct call form
        out.append(ins)
    return out


def disasm(path, args):
    return subprocess.check_output(["objdump", "-d", "--no-show-raw-insn", "-M", "intel", *args, str(path)], text=True)


def build(tmp, name, ctx_decl=CONTEXT, lit="expiry: a.expiry, nonce: a.nonce, vault: a.vault", flags=("-Copt-level=3",)):
    callee, inline, sym, body = VARIANTS[name]
    src = (PRELUDE.replace("CONTEXT", ctx_decl) + callee + RAYON.replace("INLINE", inline)
           + body.replace("CTX", CTX.replace("LIT", lit))).replace("@", chr(39))
    (tmp / "tags.rs").write_text(tags())
    (tmp / "v.rs").write_text(src)
    subprocess.run([*RUSTC, *flags, "-o", "v.o", "v.rs"], cwd=tmp, check=True)
    rows = [l.split() for l in subprocess.check_output(["nm", "-S", "v.o"], cwd=tmp, text=True).splitlines()]
    row = [r for r in rows if len(r) == 4 and r[2] in "tT" and (r[3] == sym or (sym != "batch" and sym in r[3]))][0]
    return int(row[1], 16), norm(disasm(tmp / "v.o", ["--disassemble=" + row[3]])), hashlib.sha256(src.encode()).hexdigest()


def changes(a, b):
    ops = [o for o in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes() if o[0] != "equal"]
    return sum(max(i2 - i1, j2 - j1) for _, i1, i2, j1, j2 in ops), ops


def compare(tgt, cand):
    changed, ops = changes(tgt, cand)
    mnemonics = changes([x.split(" ")[0] for x in tgt], [x.split(" ")[0] for x in cand])[0]
    return changed, mnemonics, ops


def main():
    blob = ELF.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA
    tgt = norm(disasm(ELF, ["--start-address=%#x" % START, "--stop-address=%#x" % END]))
    print(SHA, subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    print("target %#x..%#x %d bytes %d instructions; masks: direct branch/call targets, rip displacements, GOT-vs-direct call form"
          % (START, END, END - START, len(tgt)))
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        for name in VARIANTS:
            for fl, flags in FLAGS:
                size, cand, h = build(tmp, name, flags=flags)
                changed, mchanged, _ = compare(tgt, cand)
                print("%-20s %-17s %4d bytes %3d ins; changed-ins %3d; mnemonic-sequence changes %3d; src %s"
                      % (name, fl, size, len(cand), changed, mchanged, h[:12]))
        size, cand, _ = build(tmp, "rayon-consume-iter")
        print("residual rayon-consume-iter opt3 (target -, candidate +):")
        for _, i1, i2, j1, j2 in compare(tgt, cand)[2]:
            for x in tgt[i1:i2]:
                print("  -", x)
            for x in cand[j1:j2]:
                print("  +", x)
        if "--sweep" in sys.argv:
            names = ["expiry", "nonce", "vault"]
            types = dict(expiry="Option<u64>", nonce="u64", vault="Option<Address>")
            seen = dict()
            for rc in ("/**/ #[repr(C)] ", ""):
             for decl in itertools.permutations(names):
                for lit in itertools.permutations(names):
                    ctx = rc + "pub struct Context { " + ", ".join(k + ": " + types[k] for k in decl) + " }"
                    try:
                        size, cand, _ = build(tmp, "rayon-consume-iter", ctx, ", ".join(k + ": a." + k for k in lit))
                    except subprocess.CalledProcessError:
                        seen.setdefault("layout-rejected", []).append(decl)
                        continue
                    seen.setdefault((size, compare(tgt, cand)[0]), []).append((decl, lit))
            for k, v in sorted(seen.items(), key=str):
                print("sweep", k, len(v))


main()
