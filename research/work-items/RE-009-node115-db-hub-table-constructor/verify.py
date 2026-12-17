"""Static checks (default) and optional clean-room rebuild comparison for the
node #115 db/src/db_hub.rs:51 generic table constructor (6 FDEs x 1,056 B).

No captured binary is executed. --rebuild compiles the model under model/ with
rustc +1.95.0 (ThinLTO, codegen-units=256, opt-level=3, overflow-checks) and
reports the comparison; it does not claim a match unless one exists.
"""
from __future__ import annotations

import argparse, difflib, glob, hashlib, importlib.util, os, re, shutil, struct, subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
BIN = REPO / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 0x420
GROUPS = {
    "cgu-a": {"starts": [0x3D4C7C0, 0x3D4CBE0, 0x3D4D000], "location": 0x646E350, "prefix_table": 0x6479DF0, "debug_fmt": 0x3D5CA00, "msg": 0x7A0590},
    "cgu-b": {"starts": [0x57C58D0, 0x57C5CF0, 0x57C6110], "location": 0x649D960, "prefix_table": 0x64B1038, "debug_fmt": 0x57E9350, "msg": 0x918714},
}
PREFIXES = "cA lu nf bi Ps uf aT rh et fH aH oh ts th up ua se gP de dr vb Et En Eb so sq Ea Ec Es".split()
HEX5 = "0x" + "[0-9a-f]" * 5 + "+"


def load():
    d = BIN.read_bytes()
    assert hashlib.sha256(d).hexdigest() == SHA, "target digest mismatch"
    phoff = struct.unpack_from("<Q", d, 0x20)[0]; n = struct.unpack_from("<H", d, 0x38)[0]
    segs = []
    for i in range(n):
        t, _f, off, va, _pa, fs, _ms, _al = struct.unpack_from("<IIQQQQQQ", d, phoff + i * 56)
        if t == 1:
            segs.append((va, off, fs))
    rel = {}
    out = subprocess.run(["readelf", "-rW", str(BIN)], capture_output=True, text=True, check=True).stdout
    for ln in out.splitlines():
        p = ln.split()
        if len(p) >= 4 and p[2] == "R_X86_64_RELATIVE":
            rel[int(p[0], 16)] = int(p[3], 16)

    def rd(va, k):
        for v, o, fs in segs:
            if v <= va < v + fs:
                return d[o + va - v:o + va - v + k]
        raise KeyError(hex(va))
    return rd, rel


def norm_disasm(lines):
    res = []
    for ln in lines.splitlines():
        m = re.match(r"^\s*[0-9a-f]+:\t(.*)$", ln)
        if not m:
            continue
        s = re.sub(r"<[^>]*>", "", m.group(1)); s = re.sub(r"#.*$", "", s)
        s = re.sub(r"\[rip\+0x[0-9a-f]+\]", "[rip+X]", s)
        s = re.sub(HEX5, "X", s)
        s = re.sub(r"^(j[a-z]+|call)\s+[0-9a-f]+\s*$", r"\1 L", s)
        res.append(s.rstrip())
    return res


def target_text(start):
    return norm_disasm(subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel", "--start-address=" + hex(start), "--stop-address=" + hex(start + SIZE), str(BIN)], capture_output=True, text=True, check=True).stdout)


def static_checks():
    rd, rel = load()
    fde = {}
    tsv = REPO / "work/index/node-115-fde.tsv"
    if tsv.exists():
        for ln in tsv.read_text().splitlines()[1:]:
            p = ln.split("\t"); fde[int(p[0], 16)] = int(p[1], 16)
    texts = []
    for g, spec in GROUPS.items():
        loc = rd(spec["location"], 24)
        path = rd(rel[spec["location"]], struct.unpack_from("<Q", loc, 8)[0])
        line, col = struct.unpack_from("<II", loc, 16)
        assert (path, line, col) == (b"db/src/db_hub.rs", 51, 18), (g, path, line, col)
        assert rd(spec["msg"], 22) == b"no entry found for key", g
        got = [rd(rel[spec["prefix_table"] + 8 * i], 2).decode() for i in range(29)]
        assert got == PREFIXES, (g, got)
        for s in spec["starts"]:
            if fde:
                assert fde.get(s) == s + SIZE, ("FDE extent", hex(s))
            texts.append((s, target_text(s)))
    assert rd(0x431B95, 5) == b"\x04dhs/", "format template"
    base = texts[0][1]
    for s, t in texts[1:]:
        assert t == base, ("windows differ beyond masked displacements", hex(s))
    state = "checked" if fde else "not checked (run make fde-index)"
    print("STATIC PASS: 6 FDEs x 1056 B equal modulo masked branch/rel32 displacements; "
          "Location db/src/db_hub.rs:51:18 in both CGUs; 29-entry prefix tables; dhs/ template; FDE extents " + state)
    return base


def rebuild(base):
    work = REPO / "work/RE-009-node115-db-hub-table-constructor"
    ws = work / "ws"
    def fix(t): return re.sub(r"^(\s*)@\[", r"\1#[", t, flags=re.M)
    for c in ("base_crate", "dbt", "app"):
        (ws / c / "src").mkdir(parents=True, exist_ok=True)
    shutil.copy(HERE / "model/kind.rs", ws / "kind.rs")
    (ws / "Cargo.toml").write_text("[workspace]\nmembers = [\"base_crate\", \"dbt\", \"app\"]\nresolver = \"2\"\n\n[profile.release]\nopt-level = 3\nlto = \"thin\"\noverflow-checks = true\ncodegen-units = 256\n")
    (ws / "base_crate/Cargo.toml").write_text("[package]\nname = \"base_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
    (ws / "dbt/Cargo.toml").write_text("[package]\nname = \"dbt\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nbase_crate = { path = \"../base_crate\" }\n")
    (ws / "app/Cargo.toml").write_text("[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nbase_crate = { path = \"../base_crate\" }\ndbt = { path = \"../dbt\" }\ntikv-jemallocator = \"=0.6.0\"\n")
    for src, dst in (("base.rs.in", "base_crate/src/lib.rs"), ("lib.rs.in", "dbt/src/lib.rs"), ("main.rs.in", "app/src/main.rs")):
        (ws / dst).write_text("#![forbid(unsafe_code)]\n" + fix((HERE / "model" / src).read_text()))
    deps = ws / "target/release/deps"
    for o in glob.glob(str(deps / "app-*.o")):
        os.unlink(o)
    env = dict(os.environ, CARGO_TARGET_DIR=str(ws / "target"), RUSTFLAGS="-C save-temps")
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--release", "--manifest-path", str(ws / "Cargo.toml")], env=env, check=True, capture_output=True)
    spec = importlib.util.spec_from_file_location("w2", REPO / "research/work-items/RE-009-node115-storage-abci-logic-wave2-byte-matches/verify.py")
    w2 = importlib.util.module_from_spec(spec); spec.loader.exec_module(w2)
    best = None
    for o in sorted(glob.glob(str(deps / "app-*.rcgu.o"))):
        for sym, (cb, _rels) in w2.parse_obj_sections(Path(o).read_bytes()).items():
            if "DbTable" not in sym or "3new" not in sym:
                continue
            (work / "c.bin").write_bytes(cb)
            c = norm_disasm(subprocess.run(["objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", "--no-show-raw-insn", str(work / "c.bin")], capture_output=True, text=True).stdout)
            changed = sum(1 for x in difflib.unified_diff(base, c, n=0, lineterm="") if x[:1] in "+-" and not x.startswith(("+++", "---")))
            if best is None or changed < best[2]:
                best = (sym, len(cb), changed, len(c))
    _sym, n, changed, ninsn = best
    print("REBUILD: %d B vs %d B target; %d vs %d insns; %d changed normalized lines; match=%s" % (n, SIZE, ninsn, len(base), changed, n == SIZE and changed == 0))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    a = ap.parse_args()
    b = static_checks()
    if a.rebuild:
        rebuild(b)
