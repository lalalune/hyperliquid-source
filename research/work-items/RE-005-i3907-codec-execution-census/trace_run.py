"""trace_run.py SCRIPT OUT [args]: run one verifier and record every #115 pc that its interpreter executed on
unpatched bytes, one hexadecimal address per line in OUT.<pid>. Forked worker processes write their own file."""
import builtins, hashlib, os, runpy, sys
script, out = sys.argv[1], sys.argv[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PCS, SKIPPED = set(), [0]
real_build = builtins.__build_class__
_ok = {}
def pristine(image):
    blob = getattr(image, "blob", None)
    if blob is None: return True
    if getattr(image, "_tr_len", None) is None:
        try: image._tr_len = hashlib.sha256(bytes(blob)).hexdigest() == SHA
        except AttributeError: return True
    return image._tr_len
def collect(self):
    if getattr(self, "patches", None): SKIPPED[0] += 1; return
    image = getattr(self, "image", None)
    if image is not None and not pristine(image): SKIPPED[0] += 1; return
    seen = getattr(self, "seen", None)
    if not isinstance(seen, (set, dict)): seen = getattr(self, "cache", None)
    if isinstance(seen, (set, dict)): PCS.update(x for x in seen if isinstance(x, int)); dump()
def build(func, name, *bases, **kw):
    cls = real_build(func, name, *bases, **kw)
    if "run" in cls.__dict__ and ("step" in cls.__dict__ or "Machine" in name or "Emu" in name):
        run = cls.__dict__["run"]
        if callable(run):
            def wrapped(self, *a, **k):
                try: return run(self, *a, **k)
                finally: collect(self)
            cls.run = wrapped
    return cls
builtins.__build_class__ = build
DONE = {}
def dump():
    pid = os.getpid(); done = DONE.setdefault(pid, set()); new = PCS - done
    if new:
        with open("%s.%d" % (out, pid), "a") as f: f.write("".join("%x\n" % p for p in sorted(new)))
        done |= new
sys.argv = [script] + sys.argv[3:]
sys.path[0] = os.path.dirname(os.path.abspath(script))
try: runpy.run_path(script, run_name="__main__")
finally: dump()
