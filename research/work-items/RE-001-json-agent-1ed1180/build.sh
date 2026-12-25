#!/bin/bash
# Use a completed RE-001-agent-pending-3029af0 build.
set -eu
root=work/$1
lib=$root/x86_64-unknown-linux-gnu/release/deps
args=(--edition=2021 -Csymbol-mangling-version=v0 -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes
      -L dependency=$lib -L dependency=$root/release/deps)
for dep in alt_state_decode serde rmp_serde serde_json; do
    r=("$lib/lib$dep"-*.rlib)
    test "${#r[@]}" -eq 1
    args+=(--extern "$dep=${r[0]}")
done
for variant in owned pending upper; do
    src=$variant
    if [ "$variant" = upper ]; then src=pending; fi
    dir=$root/json_agent/$variant
    mkdir -p "$dir"
    cp "$root/$src/seq.rs" "$dir/seq.rs"
    cat >>"$dir/seq.rs" <<'RS'

#[inline(never)]
pub fn json(text: &str) -> serde_json::Result<AgentTracker> {
    serde_json::from_str(text)
}
RS
    sed '/^fn main()/,$d' "$root/full/main.rs" > "$dir/main.rs"
    echo 'fn main() {' >> "$dir/main.rs"
    if [ "$variant" = upper ]; then
        cat research/work-items/RE-001-hyperliquidity-1a5d780/cleanup.rs >> "$dir/seq.rs"
        echo 'seq::io_error_users();' >> "$dir/main.rs"
    fi
    cat >> "$dir/main.rs" <<'RS'
    std::hint::black_box(seq::read as fn(&[u8]) -> _);
    std::hint::black_box(seq::json as fn(&str) -> _);
    std::hint::black_box(seq::skip as fn(&[u8]) -> _);
}
RS
    rustc +1.95.0 --crate-type=rlib --crate-name seq "${args[@]}" -Ccodegen-units=8 "$dir/seq.rs" -o "$dir/libseq.rlib"
    rustc +1.95.0 --crate-name seq_bin "${args[@]}" -Ccodegen-units=2 -Clto=thin -Csave-temps -Clinker=true \
        --extern seq="$dir/libseq.rlib" "$dir/main.rs" --out-dir "$dir"
    echo "$variant done"
done
# Keep line tables in the library so LLVM can identify the selected defaults.
dir=$root/trialselc
mkdir -p "$dir"
cp "$root/json_agent/upper/"{seq.rs,main.rs} "$dir"
rustc +1.95.0 --crate-type=rlib --crate-name seq "${args[@]}" -Cdebuginfo=line-tables-only -Ccodegen-units=8 "$dir/seq.rs" -o "$dir/libseq.rlib"
rustc +1.95.0 --crate-name seq_bin "${args[@]}" -Ccodegen-units=2 -Clto=thin -Csave-temps -Clinker=true \
    -Cllvm-args="-cgscc-inline-replay=$(realpath "$(dirname "$0")/inline.txt")" \
    --extern seq="$dir/libseq.rlib" "$dir/main.rs" --out-dir "$dir"
