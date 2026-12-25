set -eu
d=work/i88/convert-$1
mkdir -p "$d"
cp -r research/work-items/RE-008-alt-book-user-state-decoders/harness "$d/"
sed -i '/fn from(s: UserStateSerde/i\    #[inline(never)]' "$d/harness/l/src/book.rs"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR="$d/target" RUSTFLAGS="-C relocation-model=static -C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build -j 4 --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$d/harness/Cargo.toml" >"$d/build.log" 2>&1 || { grep -Eq 'undefined (symbol|reference).*_rjem_' "$d/build.log" || { tail "$d/build.log"; exit 1; }; }
echo done
