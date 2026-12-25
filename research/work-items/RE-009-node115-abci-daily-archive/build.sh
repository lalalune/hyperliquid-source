#!/usr/bin/env bash
# Run from the repository root. Build only the independent Rust models.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
engine=${ENGINE:-src/node115-abci/src/engine}
out=$(realpath -m "${OUT:-work/abci-daily-archive}")
mkdir -p "$out"
harness=research/work-items/RE-009-node115-abci-maintenance-identity/probe
copy=research/work-items/RE-009-node115-restore-directory-copy
rustc +1.95.0 -vV
ar --version | sed -n '1p'
python3 -B -c 'import capstone, sys; print("python", sys.version.split()[0], "capstone", capstone.__version__)'
cargo +1.95.0 build --offline --locked --release --lib --manifest-path "$harness/Cargo.toml" \
    --target-dir "$out" -j1
deps=$out/release/deps
scratch=$(mktemp -d "$out"/archive.XXXXXX)
trap 'rm -rf "$scratch"' EXIT

# shlex 1.3.0 and the renderer are pinned by the earlier directory-copy packet.
crates=("${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/shlex-1.3.0.crate)
test "${#crates[@]}" = 1
checksum=0fda2ff0d084019ba4d7c6f371c95d8fd75ce3524c3cb8fb653a3023f6323e64
grep -q "$checksum" "$copy/Cargo.lock"
echo "$checksum  ${crates[0]}" | sha256sum --check --status
tar -xzf "${crates[0]}" -C "$scratch"
echo "shlex 1.3.0 crate $checksum"

flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes --target=x86_64-unknown-linux-gnu
       -L "dependency=$deps" -Cllvm-args=-threads=1 -A dead_code)
# With rust-src installed rustc records an absolute sysroot in caller
# locations. Use the compiler's own revision for the standard library.
commit=$(rustc +1.95.0 -vV | sed -n 's/^commit-hash: //p')
test "$commit" = 59807616e1fa2540724bfbac14d7976d7e4a3860
sysroot=$(rustc +1.95.0 --print sysroot)
flags+=("--remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$commit")
for name in tikv_jemallocator anyhow chrono; do
    files=("$deps"/lib"$name"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$name=${files[0]}")
done
for pass in first second unquoted; do
    dir=$scratch/$pass
    mkdir "$dir"
    cp "$packet/probe.rs" "$dir/archive.rs"
    cp "$packet/deps.rs" "$engine"/{evm_checkpoint,archive_marker}.rs "$dir/"
    cp src/node115-db/src/db_home/checkpoint.rs src/node115-base/src/{limited_display,liner_date}.rs "$dir/"
    cp "$copy/files.rs" "$dir/renderer.rs"
    if [[ $pass == unquoted ]]; then
        sed -i '/let exclude = format!/s/\\"//g' "$dir/archive.rs"
        grep -Fq -- '--exclude=**/{}' "$dir/archive.rs"
    fi
    (
        cd "$dir"
        rustc +1.95.0 --edition=2015 --crate-name=shlex --crate-type=rlib --cfg 'feature="std"' \
            ../shlex-1.3.0/src/lib.rs --cap-lints allow -O -Coverflow-checks=yes \
            -Ccodegen-units=16 -o libshlex.rlib
        flags+=(-L "dependency=$PWD" --extern shlex=libshlex.rlib)
        rustc +1.95.0 "${flags[@]}" --crate-name=deps --crate-type=rlib \
            -Ccodegen-units=16 deps.rs -o libdeps.rlib
        rustc +1.95.0 "${flags[@]}" --crate-name=archive --crate-type=staticlib \
            --extern deps=libdeps.rlib -Ccodegen-units=8 -Clto=thin \
            -Cllvm-args=-import-instr-limit=100 archive.rs -o libarchive.a
        mapfile -t members < <(ar t libarchive.a | grep -E '^libarchive\.(archive|libdeps|libshlex)\..*\.rcgu\.o$')
        test "${#members[@]}" -gt 0
        ar x libarchive.a "${members[@]}"
        rm libarchive.a
    )
done

cp "$scratch/first/libshlex.rlib" "$out/"
python3 -B "$packet/audit.py" --objects "$scratch" "$@"
bash "$packet/test-words.sh" "$engine" "$out"
