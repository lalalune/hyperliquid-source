"""Build the selected existing #115 harnesses without running them. Linux x86-64."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import tomllib
import shutil
import subprocess
import sys

ROOT = Path.cwd().resolve()
WI = ROOT / "research/work-items"
HERE = Path(__file__).resolve().parent
RUST = ["rustc", "+1.95.0"]
SAVE = "-C save-temps"
TRIPLE = "x86_64-unknown-linux-gnu"
BATCH = "RE-007-node115-dex-registry-identity-batch-"


def run(cmd, cwd=ROOT, env=None, **opts):
    return subprocess.run(cmd, cwd=cwd, env=env, check=True, **opts)


def cargo(base, dest, flags=SAVE, extra=(), tail=(), env=None, **opts):
    params = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0",
                  CARGO_TARGET_DIR=str(dest), RUSTFLAGS=flags)
    params.update(env or {})
    kind = "rustc" if tail else "build"
    cmd = ["cargo", "+1.95.0", kind, "--release", "--locked", "--offline", *extra]
    if tail:
        cmd += ["--", *tail]
    return run(cmd, cwd=base, env=params, **opts)


def stage_dispatch(src, out):
    """Use the actual existing cancellers at the in-loop call to cancel_user_orders."""
    shutil.copytree(src, out)
    p = out/"cancel.rs"
    text = p.read_text(encoding="utf-8")
    old = "sweep(st, user, 0, k, 0x10, true);"
    call = ("crate::ucancel::cancel_user_orders(st, user, "
            "Some(crate::ucancel::Asset::Perp(k as usize)), 0x10, true);")
    if text.count(old) != 1:
        raise ValueError("cancel call site")
    for fn in ("cancel_assets", "dispatch"):
        text = text.replace(f"fn {fn}(st: &St2,", f"fn {fn}(st: &mut St2,")
    p.write_text(text.replace(old, call), encoding="utf-8")


def variant(it, base, dest):
    """Vary codegen grouping of real functions. No edits to assembly or object metadata."""
    cmd = [*RUST, "--edition=2021", "-O", "-Coverflow-checks=yes", "-Crelocation-model=pie",
           "--out-dir", dest]
    if it["variant"] in ("generic", "check"):
        run([*cmd, "--crate-name", "ext", "--crate-type=rlib", "-Ccodegen-units=1", base/"ext.rs"])
        src = base/("main.rs" if it["variant"] == "generic" else "hip3_check.rs")
        if it["variant"] == "check":
            old = src.read_text(encoding="utf-8")
            src = dest/src.name
            src.write_text(old.replace("dex_ex_ch7c0_hip3_check_308", "check_hip3_narrow")
                              .replace("dex_ex_ch1330_hip3_check_308", "check_hip3_wide"), encoding="utf-8")
        cmd += ["--extern", f"ext={dest}/libext.rlib", "--emit=obj", src]
    elif it["variant"] == "approval":
        cmd += ["--crate-type=lib", "-Cllvm-args=-inline-threshold=70", "--emit=obj", base/"guard.rs"]
    else:
        deps = dest.parent/it["needs"]/"release/deps"
        manifest = tomllib.loads((base/"Cargo.toml").read_text(encoding="utf-8"))
        cmd += ["--crate-name", manifest["package"]["name"], "--crate-type=bin", "-Clto=thin",
                "-Csave-temps", "-Clinker=true", f"-Ldependency={deps}"]
        for dep in manifest["dependencies"]:
            key = dep.replace("-", "_")
            lib, = deps.glob(f"lib{key}-*.rlib")
            cmd += ["--extern", f"{key}={lib}"]
        src = base/"src"
        if it["variant"] == "bridge":
            stage_dispatch(src, dest/"src")
            src = dest/"src"
        elif it["variant"] == "layout":
            old = (src/"main.rs").read_text(encoding="utf-8")
            src = dest/"src"
            src.mkdir()
            old = re.sub(r"\bSt2\b", "ExchangeWide", old)
            (src/"main.rs").write_text(re.sub(r"\bSt\b", "ExchangeNarrow", old), encoding="utf-8")
        cmd += [src/"main.rs"]
    cmd += ["-Ccodegen-units=" + str(it["units"])]
    if it.get("v0"):
        cmd.append("-Csymbol-mangling-version=v0")
    run(cmd)


def refresh_remarks(remarks, expected):
    """Resolve just the crate disambiguators in the three saved LLVM inline directives."""
    def split(line):
        head, call = line.split(" at callsite ", 1)
        return head[:head.rindex("'")+1], call

    def key(text):
        return re.sub("Cs[0-9A-Za-z]+_", "Cs_", text)

    out = []
    for old in expected.splitlines():
        head, call = split(old)
        candidates = set()
        for line in remarks:
            if not line.startswith(old.split("'")[0]) or " at callsite " not in line:
                continue
            a, b = split(line)
            if " will not be inlined into " in head:
                a = a.replace(" inlined into ", " will not be inlined into ")
            if key(head) == key(a) and key(call) == key(b):
                candidates.add(a+old[len(head):].split(" at callsite ")[0]+" at callsite "+b)
        if len(candidates) != 1:
            raise ValueError("expected one LLVM remark per replay request")
        out.extend(candidates)
    if len(out) != 3:
        raise ValueError("expected three LLVM requests")
    return "\n".join(out)+"\n"


def hip3_json(base, dest, stage):
    probe = stage/"probe/harness"
    shutil.copytree(WI/(BATCH+"12")/"harness", probe)
    for name in ("Cargo.lock", "Cargo.toml", "l/Cargo.toml"):
        file = probe/name
        file.write_text(file.read_text(encoding="utf-8").replace("node-runtime/vendor/serde_json",
                                                 "global-constants/vendor/serde_json")
                        .replace("1.0.154", "1.0.152"), encoding="utf-8")
    vendor = dest/"src/global-constants/vendor/serde_json-1.0.152"
    flags = [f"--remap-path-prefix={vendor}=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json",
             "-C", "save-temps", "-C", "symbol-mangling-version=v0", "-C", "llvm-args=-import-instr-limit=70"]
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(probe.parent),
               CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
    command = ["cargo", "+1.95.0", "rustc", "-p", "alt_state_decode_bin", "--config",
               'profile.release.package.alt_state_decode.debug="line-tables-only"',
               "--release", "--offline", "--locked", "-j1", "--"]
    log = run([*command, "-C", "llvm-args=-inline-cold-callsite-threshold=56",
               "-C", "llvm-args=-pass-remarks=inline"], cwd=probe, env=env, capture_output=True, text=True)
    replay = dest/"inline.txt"
    replay.write_text(refresh_remarks(log.stderr.splitlines(), (base/"inline.txt").read_text(encoding="utf-8")), encoding="utf-8")
    run([*command, "-C", "llvm-args=-cgscc-inline-replay="+str(replay)], cwd=probe, env=env)


def recipe(name, dest, plan):
    it = plan[name]
    base = ROOT / it["source"]
    mode = it.get("mode", "cargo")
    if mode == "cargo":
        cargo(base, dest, it.get("flags", SAVE), it.get("args", ()),
              it.get("tail", ()), it.get("env"))
    elif mode == "central":
        import runpy
        old = runpy.run_path(str(base/"census.py"))
        probe = dest/"probe"
        shutil.copytree(old["BASE"], probe, ignore=shutil.ignore_patterns("target"))
        (probe/"base/src/lib.rs").write_text(old["base_code"](), encoding="utf-8")
        shutil.copyfile(base/"central.rs", probe/"exch/src/lib.rs")
        run(old["CARGO"], cwd=probe, env=dict(os.environ, RUSTFLAGS=old["LINK"],
                                              CARGO_TARGET_DIR=str(dest)))
    elif mode == "sibling":
        run([sys.executable, "-B", base/"build.py", dest/"run", *it.get("args", ())])
    elif mode == "deploy":
        import runpy
        runpy.run_path(str(base/"verify.py"))["build"](dest)
    elif mode == "reserve":
        gate = dest.parent/it["needs"]/"run"
        deps = gate/"release/deps"
        cmd = [*RUST, "--edition=2021", "-O", "-Coverflow-checks=yes", "-Crelocation-model=pie",
               "--crate-name", "reserve_gate", "--crate-type=bin", "-Clto=thin", "-Csave-temps",
               "-Clinker=true", f"-Ldependency={deps}", "-Ccodegen-units=2", "--out-dir", dest]
        for name in ("dexreg_ext", "tikv_jemallocator"):
            rlib, = deps.glob(f"lib{name}-*.rlib")
            cmd += ["--extern", f"{name}={rlib}"]
        run([*cmd, "-Csymbol-mangling-version=v0", gate/"probe/oracle.rs"])
    elif mode == "variant":
        variant(it, base, dest)
    elif mode == "wave":
        import runpy
        old = WI / "RE-007-node115-dex-registry-cgu-unwind-identity"
        runpy.run_path(str(old/"verify.py"))["compile_harness"]("rustc", base.name, None, dest)
    elif mode == "codec":
        # Same stable metadata as the original identity-batch-4 verifier.
        log = cargo(base, dest/"deps", extra=["-v"], capture_output=True, text=True)
        line, = [s for s in log.stderr.splitlines() if "Running" in s and "--crate-name dex_codec115" in s]
        cmd = shlex.split(line.strip()[len("Running `"):-1])
        while "=" in cmd[0]:
            cmd.pop(0)
        cmd = ["metadata=dex115" if s.startswith("metadata=") else
               "extra-filename=" if s.startswith("extra-filename=") else s
               for s in cmd if not s.startswith("incremental=")]
        for cfg, units in it["variants"]:
            sub = dest / f"{cfg}.{units}"
            sub.mkdir()
            cmd[cmd.index("--out-dir")+1] = str(sub)
            run([*cmd, "-C", f"codegen-units={units}",
                 *(f"--cfg={flag}" for flag in cfg.split(","))], cwd=base,
                env=dict(os.environ, CARGO_PKG_NAME="dex_codec115"))
    elif mode == "rmp":
        # The original packet stages a private rmp-serde with serialize_f64 outlined.
        p = dest / "probe"
        shutil.copytree(base / "probe", p)
        text = (p / "Cargo.toml.in").read_text(encoding="utf-8").replace("@ROOT@", str(ROOT))
        for alias, crate, unit, anchor in json.loads((base / "specs.json").read_text(encoding="utf-8"))["patches"]:
            if alias != "RMPS" or anchor.strip() != "fn serialize_f64(":
                raise ValueError("rmp-serde outline anchor")
            private = dest / alias
            shutil.copytree(ROOT / crate, private)
            src = private / unit
            body = src.read_text(encoding="utf-8")
            at = body.index(anchor)
            src.write_text(body[:at]+"#[inline(never)]\n"+body[at:], encoding="utf-8")
            text = text.replace(f"@{alias}@", str(private))
        (p / "Cargo.toml").write_text(text, encoding="utf-8")
        cargo(p, dest)
    elif mode == "registry":
        cargo(ROOT / "src/dex-registry", dest, "")
        cmd = [*RUST, "--edition=2021", "-O", "-Coverflow-checks=yes", "-Crelocation-model=pie"]
        lib = ["--extern", f"dex_registry={dest}/release/libdex_registry.rlib",
               "-L", f"dependency={dest}/release/deps"]
        for cfg in ("wide", "small"):
            path = WI / (BATCH+"1")
            out = dest / cfg
            out.mkdir()
            flags = [*cmd, "--cfg", cfg, "--out-dir", out]
            run([*flags, "--crate-type=rlib", "large.rs"], cwd=path)
            run([*flags, "-Ccodegen-units=4", "-Cllvm-args=-disable-branch-fold", *lib,
                 "--extern", f"report={out}/liblarge.rlib", "--emit=obj", "row.rs"], cwd=path)
        flags = [*cmd, "-Ccodegen-units=16", *lib, "--out-dir", dest]
        run([*flags, "-Cllvm-args=-simplifycfg-branch-fold-threshold=1", "--emit=obj", "member.rs"],
            cwd=WI/(BATCH+"2"))
        run([*flags, "--crate-type=rlib", "names.rs"], cwd=WI/(BATCH+"3"))
        run([*flags, "--extern", f"names={dest}/libnames.rlib", "--emit=obj", "name.rs"],
            cwd=WI/(BATCH+"3"))
    elif mode == "label":
        item = "search.rs" if name == "label-search" else "validate.rs"
        shutil.copyfile(base/item, dest/item)
        run([*RUST, "--edition=2021", "-O", "-Coverflow-checks=yes", "-Clto=thin",
             "-Ccodegen-units=1", "--emit=obj", "-Csave-temps", "-Cllvm-args=-tail-dup-size=1",
             item], cwd=dest, env=dict(os.environ, RUSTC_BOOTSTRAP="1") if item=="validate.rs" else None)
    elif mode == "median":
        run(["bash", base/"build.sh", dest],
            env=dict(os.environ, RUNS="first", JOBS="3", PROGRAMS="state12 state16"))
    elif mode == "freeze":
        sysroot = subprocess.check_output([*RUST, "--print", "sysroot"], text=True).strip()
        remap = sysroot+"/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860"
        cargo(base, dest, "", ["--lib"], ["-Csave-temps", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all",
                                        "--remap-path-prefix", remap])
    elif mode == "book":
        v = ROOT / "src/node115-risk-spot-hold-reserve/vendor"
        cmd = [*RUST, "-O", "-Coverflow-checks=yes", "--out-dir", dest]
        lib = [*cmd, "--crate-type=rlib", "--cap-lints=allow"]
        run([*lib, "--crate-name", "equivalent", v/"equivalent-1.0.3/src/lib.rs"])
        run([*lib, "--edition=2021", "--crate-name", "hashbrown", v/"hashbrown-0.15.2/src/lib.rs"])
        run([*lib, "--edition=2021", "--crate-name", "indexmap", "--cfg", 'feature="std"',
             "--extern", f"hashbrown={dest}/libhashbrown.rlib", "--extern", f"equivalent={dest}/libequivalent.rlib",
             v/"indexmap-2.7.1/src/lib.rs"])
        run([*cmd, "--edition=2024", "--crate-name", "probe", "--crate-type=bin", "-Csave-temps",
             "-Clinker=true", "-Clto=thin", "-Ccodegen-units=8", f"-Ldependency={dest}",
             "--extern", f"indexmap={dest}/libindexmap.rlib", base/"book.rs"])
    elif mode == "generic":
        flags = [*RUST, "--edition=2021", "-O", "-Coverflow-checks=yes", "-Crelocation-model=pie"]
        run([*flags, "--crate-name", "ext", "--crate-type=rlib", "-Ccodegen-units=1", "--out-dir",
             dest, base/"ext.rs"])
        source = base / ("main.rs" if name == "generic" else "hip3_check.rs")
        for units in (1,):
            folder = dest / str(units)
            folder.mkdir()
            run([*flags, "--crate-type=bin", "--extern", f"ext={dest}/libext.rlib",
                 f"-Ccodegen-units={units}", "--emit=obj", "--out-dir", folder, source])
    elif mode == "caps":
        cargo(WI/"RE-007-node115-dex-registry-pdi-sweep/probe", dest)
        deps = dest/"release/deps"
        args = [*RUST, "--edition=2024", "--crate-name", "caps", "-L", f"dependency={deps}"]
        for lib in ("support", "tikv_jemallocator"):
            path, = deps.glob(f"lib{lib}-*.rlib")
            args += ["--extern", f"{lib}={path}"]
        run([*args, "-O", "-Coverflow-checks=yes", "-Clto=thin", "-Ccodegen-units=16",
             "-Csave-temps", "--emit=obj", "--out-dir", dest, "caps.rs"], cwd=base)
    elif mode == "reader":
        # Run only the previously reviewed, build-only probe routines. Keep their
        # required ../../../../src layout under a private copy of each harness.
        import runpy
        from types import SimpleNamespace
        stage = dest/"work"/"reader"
        stage.mkdir(parents=True)
        (dest/"src").symlink_to(ROOT/"src")
        if name == "hip3-json":
            return hip3_json(base, dest, stage)
        if name == "perpdex-json":
            (dest/"research").symlink_to(ROOT/"research")
            script = (base/"build.sh").read_text(encoding="utf-8").replace("-j 4", "-j 3").replace("-threads=4", "-threads=3")
            run(["bash", "-c", script, "build.sh", "work/out"], cwd=dest)
            return
        file = "replay.py" if name in ("disabled","hip3-dispatch") else "census.py"
        module = runpy.run_path(str(base/file))
        original = subprocess.run
        def limited(cmd, *args, **kwargs):
            cmd = list(cmd)
            if cmd[0] == "cargo":
                if "--offline" not in cmd or "--locked" not in cmd:
                    raise ValueError("offline locked Cargo only")
                cmd = ["-j3" if x == "-j5" else x for x in cmd]
                if "-j" in cmd:
                    cmd[cmd.index("-j")+1] = "3"
            return original(cmd, *args, **kwargs)
        for fn in ("build", "compile_driver"):
            if fn in module:
                module[fn].__globals__["subprocess"] = SimpleNamespace(run=limited)

        if name in ("moh","json-moh"):
            src = stage/"probe"
            if name == "moh":
                module["load_support"]()
                module["stage"](src)
                prefix = f"--remap-path-prefix={ROOT}/src/node-runtime/vendor/rmp-serde-1.3.0=" + module["RMP_PATH"]
            else:
                module["setup"]()
                module["stage"](src, False)
                os.environ.pop("CARGO_ENCODED_RUSTFLAGS", None)
                prefix = f"--remap-path-prefix={ROOT}/src/node-runtime/vendor/serde_json-1.0.154=" + module["PREFIX"]
            cargo(src, dest, SAVE+" "+prefix)
        elif name == "disabled":
            module["compile_driver"](stage)
        elif name == "hip3-low":
            module["build"](stage, WI/(BATCH+"10")/"harness")
        else:
            deeper = stage/"probe"
            deeper.mkdir()
            module["build"](deeper)
    elif mode == "pretty":
        original = WI / "RE-009-node115-abci-multisig-signers-json/probe"
        gm = WI / "RE-001-node115-priority-gm"
        alloc = WI / "RE-006-i3915-tracker-writers/probe.rs"
        vendor = ROOT/"src/node-runtime/vendor"
        (dest/"src").symlink_to(ROOT/"src")
        stage = dest/"work/model/input/probe"
        for unit in ("sig", "app"):
            (stage/unit/"src").mkdir(parents=True)
            lines = (original/unit/"Cargo.toml").read_text(encoding="utf-8").splitlines(keepends=True)
            (stage/unit/"Cargo.toml").write_text("".join(s for s in lines if "tikv" not in s), encoding="utf-8")
        shutil.copyfile(original/"Cargo.toml", stage/"Cargo.toml")
        shutil.copyfile(base/"Cargo.lock", stage/"Cargo.lock")
        lib = (gm/"lib.rs").read_text(encoding="utf-8").split("#[cfg(test)")[0]
        (stage/"sig/src/lib.rs").write_text(lib.replace("gm: u64", "user_to_deposit: Vec<([u8; 20], [u64; 2])>"), encoding="utf-8")
        app = "fn main"+(gm/"main.rs").read_text(encoding="utf-8").split("fn main")[1]
        (stage/"app/src/main.rs").write_text(alloc.read_text(encoding="utf-8").split("fn main")[0]+app.replace("gm: 42", "user_to_deposit: Vec::new()"), encoding="utf-8")
        cargo(stage, dest, f"-Csave-temps --remap-path-prefix={vendor}/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json",
              ["-p","app","--target",TRIPLE,"--config",'source.crates-io.replace-with="vendored"',
               "--config",f'source.vendored.directory="{vendor}"'], ["-Clinker=true"])
    elif mode == "spot":
        # Only stage the published Rust source, before the original test phases.
        (dest/"research").symlink_to(ROOT/"research")
        (dest/"src").symlink_to(ROOT/"src")
        (dest/"work").mkdir()
        stage = (base/"check.sh").read_text(encoding="utf-8").split("sha256sum artifacts/")[0]
        stage = stage.replace('out=$(mktemp -d work/sweep.XXXXXXXX)', 'out=work/sweep; mkdir "$out"')
        run(["bash", "-c", stage, str(base/"check.sh")], cwd=dest)
        cargo(dest/"work/sweep/model/harness", dest, "-Csave-temps -Awarnings", ["--target",TRIPLE])
    else:
        raise ValueError(f"unknown recipe {mode}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("recipes", nargs="*")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    os.environ.update(CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="3")
    os.environ.pop("CARGO_ENCODED_RUSTFLAGS", None)
    plan = json.loads((HERE/"builds.json").read_text(encoding="utf-8"))
    version = subprocess.check_output([*RUST, "-Vv"], text=True)
    if "59807616e1fa2540724bfbac14d7976d7e4a3860" not in version or "host: "+TRIPLE not in version:
        raise SystemExit("expected rustc 1.95.0 on Linux x86-64")
    print(version.rstrip(), flush=True)
    failed = []
    requested = list(args.recipes or plan)
    sequence = []
    for name in requested:
        dep = plan[name].get("needs")
        if dep and dep not in sequence and not (out/dep).is_dir():
            sequence.append(dep)
        if name not in sequence:
            sequence.append(name)
    for name in sequence:
        os.environ.pop("CARGO_ENCODED_RUSTFLAGS", None)
        dest = out / name
        dest.mkdir()
        print(f"building {name}", flush=True)
        try:
            recipe(name, dest, plan)
            print(f"built {name}", flush=True)
        except subprocess.CalledProcessError as exc:
            if exc.stderr:
                print(exc.stderr[-1800:], file=sys.stderr)
            print(f"failed {name}: status {exc.returncode}", flush=True)
            failed.append(name)
    if failed:
        raise SystemExit("failed builds: " + ", ".join(failed))


if __name__ == "__main__":
    main()
