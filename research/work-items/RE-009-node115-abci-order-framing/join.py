"""Check whether the Order result survives the existing 418-tag drop model."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
DROP = ITEMS / "RE-001-i3925-vaults-error-drop"
OUT = ROOT / "work/status32"
sys.path.insert(0, str(ITEMS / "RE-009-node115-abci-action-envelope"))
from measure import sha, require, uw


def combined_source():
    # Use the earlier packet unchanged through the public drop entry points.
    lib = (DROP / "src/lib.rs").read_text(encoding="utf-8").split("#[test]")[0]
    lib = lib.replace('include!("tags.rs");', (DROP / "src/tags.rs").read_text(encoding="utf-8"))
    s = (HERE / "probe.rs").read_text(encoding="utf-8")
    s = s[s.index("#[repr(C)]"):s.index("// Only the size")] + s[s.index("type Output"):]
    s = s.replace("Status::TooMany", "Error::E317").replace("Status::Priority", "Error::E182")
    s = s.replace("Status", "Error").replace("#[cfg(not(test))]\nfn main() {",
                                           "#[no_mangle]\npub fn expose() {")
    return lib + s


def build(v, src):
    deps = OUT / "release/deps"
    cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-name=node115_error_drop",
           "--crate-type=staticlib", "--emit=obj,link", "-Csave-temps", "-O",
           "-Ccodegen-units=3", "-Clto=thin", "-Coverflow-checks=yes",
           "-Cllvm-args=-threads=2", "-Cllvm-args=-gvn-max-num-insns=2", "-L", f"dependency={deps}"]
    for lib in ("tikv_jemallocator", "bytes", "anyhow", "serde_json", "rmp_serde"):
        path, = deps.glob(f"lib{lib}-*.rlib")
        cmd.extend(["--extern", f"{lib}={path}"])
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        folder = Path(tmp)
        (folder / "main.rs").write_text(src, encoding="utf-8")
        subprocess.run([*cmd, "main.rs"], cwd=tmp, check=True)
        files = list(folder.glob("node115_error_drop.node115_error_drop.*.rcgu.o"))
        drops = v["extract"](files)
        objects = [uw.Object(f.read_bytes()) for f in files]
        (obj, sec, pos, n), = [(o, sec, pos, n) for o in objects for names,sec,pos,n in o.functions()
                               if any("7message17h" in s for s in names)]
        fields = [(i-pos,k,obj.symbol(sym),add) for i,(k,sym,add) in sorted(obj.relocations(sec).items())
                  if pos <= i < pos+n]
        return obj.body(sec,pos,n)[0], fields, drops


def main():
    v = runpy.run_path(str(DROP / "verify.py"))
    doc = json.loads((HERE / "comparison.json").read_bytes())
    data = v["d"].NODE.read_bytes()
    require(sha(data) == doc["target_sha256"], "target")
    frames = v["u"].Frames(v["d"].read_target(data))
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release",
                    "--manifest-path", DROP / "Cargo.toml", "--target-dir", OUT, "-j3"], check=True)
    src = combined_source()
    code, fields, drops = build(v,src)
    require((code, fields, drops) == build(v,src), "two staticlib builds")
    first = doc["models"][0]
    require(sha(code) == first["sha256"], "different caller")
    require([(p,k,a) for p,k,_,a in fields] ==
            [(f["offset"],f["kind"],f["addend"]) for f in first["relocations"]], "caller fields")
    require(fields[2] == (0xb2,4,drops[v["OUTER"]]["symbol"],-4), "drop binding")
    print("Joined source", sha(src.encode()), "same caller", sha(code), "drop at +0xb2")
    saved = json.loads((DROP / "records.json").read_text(encoding="utf-8"))
    for a, row in sorted(drops.items()):
        body = bytes.fromhex(row["body"])
        previous, = [r for r in saved["records"] if r["start"] == a]
        require(previous["body"] == row["body"], "previous raw drop")
        native = frames.get(a)
        require(native["size"] == len(body), "FDE")
        target = frames.read(a,len(body))
        cmp = v["compare"](body,target,row["relocations"])
        require(cmp["relocation_qualified"], "drop comparison")
        dest = v["verify_operands"](row,drops,a,target,frames)
        require(v["u"].compare(native,frames.read,*(bytes.fromhex(row[k])
                for k in ("cie","cfi","lsda"))) == 0, "drop unwind")
        print(hex(a), len(body), sha(body), cmp["raw_equal_bytes"], cmp["non_relocation_bytes"], dest)
    require(set(drops) == set(v["SIZES"]), "incomplete drops")


if __name__ == "__main__":
    main()
