set -eu
mkdir -p work/i83
for run in a b; do
  log=work/i83/$run.log
  CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR="work/i83/$run" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build -j 4 --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-008-alt-book-user-state-decoders/harness/Cargo.toml >"$log" 2>&1 || { grep -Eq 'undefined (symbol|reference).*_rjem_' "$log" || { tail "$log"; exit 1; }; }
done
p=research/work-items/RE-006-book-user-state-194c500
python3 -B "$p/extract.py" a b >work/i83/paired.json
cmp work/i83/paired.json "$p/symbols.json"
for run in a b; do
  python3 -B "$p/frames.py" "$run" >"work/i83/frame-$run"
  cmp "work/i83/frame-$run" "$p/frames.log"
done
