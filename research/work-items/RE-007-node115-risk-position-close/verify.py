"""RE-007 (risk): rebuild node #115 position close 0x4201dd0, debit 0x42020f0 and set_table 0x4202c80, compare full FDEs.

Repo-relative, offline. Reuses create() of RE-007-risk-netting-115 for the crate and
appends close.rs, debit.rs and table.rs. Usage: python3 -B verify.py [--write | --check].
Runs no captured binary.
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
ANCHOR = "\x23[cfg(not(replay))]"
PERP_META = Path("research/work-items/RE-004-i3908-perp-and-spot-meta-wave2/l1/src/perp_meta.rs")
FLAGS = ["--crate-type=lib", "-Ccodegen-units=16", "--emit=obj",
         "-Cllvm-args=-enable-gvn-hoist", "-Cllvm-args=-gvn-hoist-max-depth=4"]
RUSTC = ["rustc", "+1.95.0", "--crate-name", "store", "--edition=2024", "-O", "-Coverflow-checks=yes"]
COMMON = {
    "5entry17h": 0x3cd25c0,
    "perp_default_leverage_420adb0": 0x420adb0,
    "insert_entry": 0x3708e80,
    "insert_mut": 0x4546900,
    "6resize17h": 0x4206f70,
    "15update_leverage17h": 0x44831a0,
}
SPECS = [
    dict(name="close", file="close.rs", start=0x4201dd0, end=0x42020ec, expect=COMMON,
         control=("    if let Leverage::Cross(_) = row.leverage { unreachable!() }\n    if let Leverage::Isolated { raw_usd, .. } = &mut row.leverage { *raw_usd = 0 }",
                  "    match &mut row.leverage {\n        Leverage::Isolated { raw_usd, .. } => *raw_usd = 0,\n        Leverage::Cross(_) => unreachable!(),\n    }"),
         label="one match for the tag test"),
    dict(name="debit", file="debit.rs", start=0x42020f0, end=0x4202455, expect=dict(COMMON, quantity_alert=0x64e4ea8),
         control=("    let amount = *amount;\n    let v = *slot;\n",
                  "    let v = *slot;\n    let amount = *amount;\n"),
         label="amount read after the old value"),
    dict(name="set_table", file="table.rs", start=0x4202c80, end=0x4202ffc,
         expect=dict(COMMON, **{"5entry17h": (0x3cd25c0, 0x3cc7880), "6cached17h": 0x3f17df0}),
         control=("    let TableArgs { cache, a, b, .. } = args;\n    let changed = *cached(cache.entry(row.table), || compare_tables(a, &row.table, b)) == 1;\n",
                  "    let changed = *cached(args.cache.entry(row.table), || compare_tables(args.a, &row.table, args.b)) == 1;\n"),
         label="closure captures the fields of args through one root"),
]


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def need(c, m):
    if not c:
        raise SystemExit("FAIL: " + m)


def target(spec):
    blob = TARGET.read_bytes()
    need(hashlib.sha256(blob).hexdigest() == TSHA, "target sha")
    e = ELFFile(open(TARGET, "rb"))
    t = e.get_section_by_name(".text")
    off = t["sh_offset"] + spec["start"] - t["sh_addr"]
    return blob[off:off + spec["end"] - spec["start"]]


def build(crate, deps, out, text):
    (crate / "store.rs").write_text(text)
    out.mkdir()
    subprocess.run(RUSTC + [str(crate / "store.rs")] + deps + FLAGS + ["--remap-path-prefix", f"{crate}=netting", "--out-dir", str(out)],
                   check=True, env=dict(os.environ, RISK_ALLOCATOR=str(crate / "allocator.rs")))
    found = {}
    for o in sorted(out.glob("*.o")):
        e = ELFFile(open(o, "rb"))
        secs = list(e.iter_sections())
        syms = list(e.get_section_by_name(".symtab").iter_symbols())
        for s in syms:
            for spec in SPECS:
                tag = "5store" + str(len(spec["name"])) + spec["name"] + "17h"
                if s["st_info"]["type"] == "STT_FUNC" and tag in s.name:
                    code = secs[s["st_shndx"]].data()[s["st_value"]:s["st_value"] + s["st_size"]]
                    rel = []
                    for rs in secs:
                        if isinstance(rs, RelocationSection) and rs["sh_info"] == s["st_shndx"]:
                            for r in rs.iter_relocations():
                                sym = syms[r["r_info_sym"]]
                                name = sym.name or secs[sym["st_shndx"]].name
                                rel.append(dict(offset=r["r_offset"] - s["st_value"], width=4, type=r["r_info_type"], addend=r["r_addend"], symbol=name))
                    found[spec["name"]] = (code, sorted(rel, key=lambda r: r["offset"]))
    need(len(found) == len(SPECS), "symbols not found")
    return found


def compare(code, rel, tg):
    mask = {r["offset"] + k for r in rel for k in range(4)}
    raw = sum(a == b for a, b in zip(code, tg))
    diff = [i for i in range(min(len(code), len(tg))) if i not in mask and code[i] != tg[i]]
    return raw, diff


def check():
    recs = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_223_0204)["records"]
    blob = (HERE / "bodies.bin").read_bytes()
    need(len(recs) == len(SPECS), "record count")
    for spec, rec in zip(SPECS, recs):
        tg = target(spec)
        code = blob[rec["source_offset"]:rec["source_offset"] + len(tg)]
        need(hashlib.sha256(code).hexdigest() == rec["source_body_sha256"], "body digest " + spec["name"])
        need(hashlib.sha256(tg).hexdigest() == rec["target_body_sha256"], "target body digest " + spec["name"])
        raw, diff = compare(code, rec["relocations"], tg)
        need(not diff and raw == rec["raw_equal"], spec["name"] + " differs outside relocations")
        for r in rec["relocations"]:
            o = r["offset"]
            need(spec["start"] + o + 4 + struct.unpack("<i", tg[o:o + 4])[0] == r["target"], "relocation destination")
        print("PASS committed body", spec["name"], hex(spec["start"]), len(code), "B, raw-equal", raw, "non-relocation diffs 0,", len(rec["relocations"]), "destinations bound")


def main():
    if "--check" in sys.argv:
        return check()
    write = "--write" in sys.argv
    print("target", TSHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    records, bodies = [], b""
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
        text = base[:i] + "".join((HERE / s["file"]).read_text() for s in SPECS) + base[i:]
        print("build", *RUSTC, "store.rs", *FLAGS, "(netting crate of RE-007-risk-netting-115 +", " + ".join(s["file"] for s in SPECS) + "), twice")
        one, two = (build(crate, deps, root / n, text) for n in ("one", "two"))
        need(one == two, "two builds differ")
        for spec in SPECS:
            tg = target(spec)
            code, rel = one[spec["name"]]
            raw, diff = compare(code, rel, tg)
            print(spec["name"], "FDE", hex(spec["start"]), hex(spec["end"]), "target sha256", hashlib.sha256(tg).hexdigest())
            print(spec["name"], len(code), "B, target", len(tg), "B, raw-equal", raw, "relocation fields", len(rel), "non-relocation diffs", len(diff))
            need(len(code) == len(tg) and not diff, spec["name"] + " does not match outside relocations")
            dest = {}
            for r in rel:
                o = r["offset"]
                d = spec["start"] + o + 4 + struct.unpack("<i", tg[o:o + 4])[0]
                print("  reloc +%#05x type %d %-72s -> %#x" % (o, r["type"], r["symbol"][:72], d))
                need(dest.setdefault(r["symbol"], d) == d, "one symbol, two destinations: " + r["symbol"])
                for k, a in spec["expect"].items():
                    if k in r["symbol"]:
                        need(d in (a if isinstance(a, tuple) else (a,)), f"{k} -> {d:#x}, expected {a}")
            for k in spec["expect"]:
                need(any(k in s for s in dest), "missing callee " + k)
            print("  named callees bound:", ", ".join(f"{k}=" + "/".join("%#x" % x for x in (a if isinstance(a, tuple) else (a,))) for k, a in spec["expect"].items()))
            old, new = spec["control"]
            need(text.count(old) == 1, "control anchor " + spec["name"])
            ccode, crel = build(crate, deps, root / ("control-" + spec["name"]), text.replace(old, new))[spec["name"]]
            craw, cdiff = compare(ccode, crel, tg)
            print("  control (" + spec["label"] + ")", len(ccode), "B, non-relocation diffs", len(cdiff))
            need(len(cdiff) > 0, "control unexpectedly matches")
            records.append(dict(
                id="node115-risk-position-%s-%x" % (spec["name"], spec["start"]), start=spec["start"], end=spec["end"],
                symbol="_ZN5store" + str(len(spec["name"])) + spec["name"], source_offset=len(bodies),
                source_body_sha256=hashlib.sha256(code).hexdigest(),
                target_body_sha256=hashlib.sha256(tg).hexdigest(), raw_equal=raw, non_relocation_diffs=0,
                relocations=[{k: r[k] for k in ("offset", "width", "type", "addend")} | {"target": dest[r["symbol"]]} for r in rel]))
            bodies += code
    rec = dict(target_sha256=TSHA, compiler="rustc 1.95.0 (59807616e 2026-04-14)", records=records)
    blobs = {"bodies.bin": bodies, "records.json": (json.dumps(rec, indent=1) + "\n").encode()}
    for name, b in blobs.items():
        if write:
            (HERE / name).write_bytes(b)
        need((HERE / name).read_bytes() == b, name + " drift")
    print("PASS", len(SPECS), "windows,", len(bodies), "B")


if __name__ == "__main__":
    main()
