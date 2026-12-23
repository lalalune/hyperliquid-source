"""RE-007 (risk): rebuild node #115 position close 0x4201dd0 and compare its full FDE.

Repo-relative, offline. Reuses create() of RE-007-risk-netting-115 for the crate and
appends close.rs. Usage: python3 -B verify.py [--write]. Runs no captured binary.
"""
import hashlib, json, os, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
sys.dont_write_bytecode = True
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
NET = HERE.parent / "RE-007-risk-netting-115"
sys.path[:0] = [str(NET), str(NET.parent / "RE-007-risk-netting-update")]
from create import create
from typed import CARGO

TARGET = Path("artifacts/node/115/hl-node")
TSHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x4201dd0, 0x42020ec
ANCHOR = "\x23[cfg(not(replay))]"
PERP_META = Path("research/work-items/RE-004-i3908-perp-and-spot-meta-wave2/l1/src/perp_meta.rs")
FLAGS = ["--crate-type=lib", "-Ccodegen-units=16", "--emit=obj",
         "-Cllvm-args=-enable-gvn-hoist", "-Cllvm-args=-gvn-hoist-max-depth=4"]
RUSTC = ["rustc", "+1.95.0", "--crate-name", "store", "--edition=2024", "-O", "-Coverflow-checks=yes"]
EXPECT = {
    "5entry17h": 0x3cd25c0,
    "perp_default_leverage_420adb0": 0x420adb0,
    "insert_entry": 0x3708e80,
    "insert_mut": 0x4546900,
    "6resize17h": 0x4206f70,
    "15update_leverage17h": 0x44831a0,
}
CONTROL = ("    if let Leverage::Cross(_) = row.leverage { unreachable!() }\n    if let Leverage::Isolated { raw_usd, .. } = &mut row.leverage { *raw_usd = 0 }",
           "    match &mut row.leverage {\n        Leverage::Isolated { raw_usd, .. } => *raw_usd = 0,\n        Leverage::Cross(_) => unreachable!(),\n    }")


def need(c, m):
    if not c:
        raise SystemExit("FAIL: " + m)


def target():
    blob = TARGET.read_bytes()
    need(hashlib.sha256(blob).hexdigest() == TSHA, "target sha")
    e = ELFFile(open(TARGET, "rb"))
    t = e.get_section_by_name(".text")
    off = t["sh_offset"] + START - t["sh_addr"]
    return blob[off:off + END - START]


def build(crate, deps, out, text):
    (crate / "store.rs").write_text(text)
    out.mkdir()
    subprocess.run(RUSTC + [str(crate / "store.rs")] + deps + FLAGS + ["--remap-path-prefix", f"{crate}=netting", "--out-dir", str(out)],
                   check=True, env=dict(os.environ, RISK_ALLOCATOR=str(crate / "allocator.rs")))
    for o in sorted(out.glob("*.o")):
        e = ELFFile(open(o, "rb"))
        secs = list(e.iter_sections())
        syms = list(e.get_section_by_name(".symtab").iter_symbols())
        for s in syms:
            if s["st_info"]["type"] == "STT_FUNC" and "5store5close17h" in s.name:
                code = secs[s["st_shndx"]].data()[s["st_value"]:s["st_value"] + s["st_size"]]
                rel = []
                for rs in secs:
                    if isinstance(rs, RelocationSection) and rs["sh_info"] == s["st_shndx"]:
                        for r in rs.iter_relocations():
                            sym = syms[r["r_info_sym"]]
                            name = sym.name or secs[sym["st_shndx"]].name
                            rel.append(dict(offset=r["r_offset"] - s["st_value"], width=4, type=r["r_info_type"], addend=r["r_addend"], symbol=name))
                return code, sorted(rel, key=lambda r: r["offset"])
    raise SystemExit("FAIL: close symbol not found")


def compare(code, rel, tg):
    mask = {r["offset"] + k for r in rel for k in range(4)}
    raw = sum(a == b for a, b in zip(code, tg))
    diff = [i for i in range(min(len(code), len(tg))) if i not in mask and code[i] != tg[i]]
    return raw, diff


def check():
    tg = target()
    code = (HERE / "bodies.bin").read_bytes()
    rec, = json.loads((HERE / "records.json").read_text())["records"]
    need(hashlib.sha256(code).hexdigest() == rec["source_body_sha256"], "bodies.bin digest")
    need(hashlib.sha256(tg).hexdigest() == rec["target_body_sha256"], "target body digest")
    raw, diff = compare(code, rec["relocations"], tg)
    need(len(code) == len(tg) and not diff and raw == rec["raw_equal"], "committed body differs outside relocations")
    for r in rec["relocations"]:
        o = r["offset"]
        need(START + o + 4 + struct.unpack("<i", tg[o:o + 4])[0] == r["target"], "relocation destination")
    print("PASS committed body", hex(START), len(code), "B, raw-equal", raw, "non-relocation diffs 0,", len(rec["relocations"]), "destinations bound")


def main():
    if "--check" in sys.argv:
        return check()
    write = "--write" in sys.argv
    tg = target()
    print("target", TSHA, "FDE", hex(START), hex(END), len(tg), "B sha256", hashlib.sha256(tg).hexdigest())
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        subprocess.run(CARGO + ["--target-dir", str(root)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        dep = root / "release/deps"
        deps = ["-L", "dependency=" + str(dep)]
        for lib in ("indexmap", "leverage_update_sink"):
            rlib, = dep.glob("lib" + lib + "-*.rlib")
            deps += ["--extern", lib + "=" + str(rlib)]
        src = create(root / "netting")
        crate = src.parent
        pm = crate / "l1/src/perp_meta.rs"
        if not pm.exists():
            shutil.copy(PERP_META, pm)
        base = src.read_text()
        i = base.index(ANCHOR)
        text = base[:i] + (HERE / "close.rs").read_text() + base[i:]
        print("build", *RUSTC, "store.rs", *FLAGS, "(netting crate of RE-007-risk-netting-115 + close.rs), twice")
        results = [build(crate, deps, root / n, text) for n in ("one", "two")]
        need(results[0] == results[1], "two builds differ")
        code, rel = results[0]
        raw, diff = compare(code, rel, tg)
        print("close", len(code), "B, target", len(tg), "B, raw-equal", raw, "relocation fields", len(rel), "non-relocation diffs", len(diff))
        need(len(code) == len(tg) and not diff, "close does not match outside relocations")
        dest = {}
        for r in rel:
            o = r["offset"]
            d = START + o + 4 + struct.unpack("<i", tg[o:o + 4])[0]
            print("  reloc +%#05x type %d %-72s -> %#x" % (o, r["type"], r["symbol"][:72], d))
            need(dest.setdefault(r["symbol"], d) == d, "one symbol, two destinations: " + r["symbol"])
            for k, a in EXPECT.items():
                if k in r["symbol"]:
                    need(d == a, f"{k} -> {d:#x}, expected {a:#x}")
        for k, a in EXPECT.items():
            need(any(k in s for s in dest), "missing callee " + k)
        print("named callees bound:", ", ".join(f"{k}={a:#x}" for k, a in EXPECT.items()))
        need(text.count(CONTROL[0]) == 1, "control anchor")
        ccode, crel = build(crate, deps, root / "control", text.replace(CONTROL[0], CONTROL[1]))
        craw, cdiff = compare(ccode, crel, tg)
        print("control (match Isolated => .., Cross => unreachable!())", len(ccode), "B, non-relocation diffs", len(cdiff))
        need(len(cdiff) > 0, "control unexpectedly matches")
    rec = dict(target_sha256=TSHA, compiler="rustc 1.95.0 (59807616e 2026-04-14)", records=[dict(
        id="node115-risk-position-close-4201dd0", start=START, end=END, symbol="_ZN5store5close",
        source_offset=0, source_body_sha256=hashlib.sha256(code).hexdigest(),
        target_body_sha256=hashlib.sha256(tg).hexdigest(), raw_equal=raw, non_relocation_diffs=0,
        relocations=[{k: r[k] for k in ("offset", "width", "type", "addend")} | {"target": dest[r["symbol"]]} for r in rel])])
    blobs = {"bodies.bin": code, "records.json": (json.dumps(rec, indent=1) + "\n").encode()}
    for name, b in blobs.items():
        if write:
            (HERE / name).write_bytes(b)
        need((HERE / name).read_bytes() == b, name + " drift")
    print("PASS")


if __name__ == "__main__":
    main()
