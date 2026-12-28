"""Assemble this single #115 Rust probe from the existing MIT harnesses."""
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLD = HERE.parent / "RE-007-i3916-resting-fee-rate"
QUOTE = HERE.parent / "RE-004-fees-perp-quote"
FEES = ROOT / "src/node115-fees/src"
ORACLE = HERE.parent / "RE-010-node115-exchange-perp-match-fees"


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# Reuse the original ELF object reader, including the Location relocation.
# The prior allowance list, displacement shift and comparator are never used.
old = module(OLD / "verify.py", "prior_fee")
check, sha = old.check, old.sha
CMD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j1"]
FLAGS = f"-Csymbol-mangling-version=v0 -Csave-temps --remap-path-prefix={old.VENDOR}={old.REMAP}"


def before(text, start, stop):
    i = text.index(start)
    return text[i:text.index(stop, i)]


def prepare(dst):
    """Place the project three levels below the root for the prior Cargo path pins."""
    for file in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(OLD / file, dst / file)
    src = dst / "src"
    q = src / "quote"
    q.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(HERE / "main.rs", src / "main.rs")
    shutil.copyfile(HERE / "fixtures.rs", q / "fixtures.rs")
    users = before((OLD / "src/main.rs").read_text(encoding="utf-8"), "#[inline(never)]\nfn exercise", "    let d = PerpDex")
    (src / "map_users.rs").write_text(users.replace("fn main()", "fn map_users()") + "}\n", encoding="utf-8")

    # RE-004-fees-perp-quote/build.sh assembles the same tracker and discount
    # functions. Keep the two separately called stake routines out of line.
    shutil.copyfile(FEES / "volume_fold.rs", q / "volume_fold.rs")
    referral = (FEES / "referral_volume.rs").read_text(encoding="utf-8")
    (q / "referral_volume.rs").write_text(referral.replace("    fn entries(", "    pub(super) fn entries("), encoding="utf-8")
    stake = before((FEES / "stake_delta.rs").read_text(encoding="utf-8"), "struct Activity", "#[cfg(test)]")
    for name in ("0xfe", "0xff"):
        stake = stake.replace(f"== [{name}; 20]", f"== Address([{name}; 20])")
    discount = before(referral, "impl ReferralTracker {", "\n}") + "\n}\n"
    discount = discount.replace("impl ReferralTracker", "impl StakeTracker")
    discount = discount.replace("!user.referred", "user.referrer.is_none()")
    methods = (stake + discount).replace("    pub fn ", "    #[inline(never)]\n    pub fn ")
    (q / "discounts.rs").write_text(methods, encoding="utf-8")
    quote = (QUOTE / "quote.rs").read_text(encoding="utf-8")
    flat = before(quote, "#[repr(C)]\npub struct Request", "#[repr(C)]\n#[derive(Debug, PartialEq)]\npub struct Credit")
    quote = quote.replace(flat, "use super::Request;\n\n")
    for field in ("multiplier", "reduced"):
        quote = quote.replace("req." + field, "req.pricing." + field)
    (q / "mod.rs").write_text(quote.replace("#[cfg(test)]\nmod checks;", "pub(crate) mod fixtures;"), encoding="utf-8")
    return {str(f.relative_to(dst)): sha(f.read_bytes()) for f in
            [dst / "Cargo.toml", dst / "Cargo.lock", *sorted(src.rglob("*.rs"))]}


def build(dst):
    dst.mkdir()
    inputs = prepare(dst)
    env = dict(os.environ, CARGO_TARGET_DIR=str(dst / "target"), CARGO_HOME=str(dst / "home"),
               CARGO_INCREMENTAL="0", RUSTFLAGS=FLAGS)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    print("clean", *CMD, flush=True)
    build_log = dst / "cargo.log"
    with build_log.open("wb") as log:
        subprocess.run(CMD, cwd=dst, env=env, stderr=log, check=True)
    (dst / "inputs.json").write_text(json.dumps(inputs, indent=2) + "\n", encoding="utf-8")
    binary, body, edges = extract(dst)
    print(dst.name, len(body), sha(body), len(edges), "relocations", flush=True)


def extract(dst):
    binary = dst / "target/release/resting_fee"
    objects = sorted(binary.parent.glob("deps/resting_fee-*.resting_fee.*.rcgu.o"))
    old.DEFINED.clear()
    found = []
    for obj in objects:
        raw = obj.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        elf = ELFFile(io.BytesIO(raw))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_shndx"] == "SHN_UNDEF":
                continue
            if sym.name.startswith("anon."):
                old.DEFINED[sym.name] = elf, sym
            if sym["st_info"]["type"] == "STT_FUNC" and sym.name.endswith("resting_fee_rate"):
                found.append((elf, sym))
    check(len(found) == 1, "ambiguous rate symbol")
    elf, sym = found[0]
    check(old.demangle([sym.name]) == [old.FUNCS[0]["symbol"]], "rate symbol")
    body, edges = old.extract(elf, sym)
    return binary, body, edges


if __name__ == "__main__":
    work = Path(sys.argv[1]).resolve()
    check(work.parent == ROOT / "work", "use work/<fresh directory>")
    work.mkdir(parents=True)
    print("RUSTFLAGS", FLAGS.replace(str(ROOT), "$ROOT"))
    for name in ("a", "b"):
        build(work / name)
