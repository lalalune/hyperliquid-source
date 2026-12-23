#!/usr/bin/env bash
set -euo pipefail
src=research/work-items/RE-012-node115-cold-quorum-closure/model
o=$1
mkdir "$o"
cp "$src/l1/src/lib.rs" "$o/l1.rs"
sed '/^pub fn cold_check(/,$d' "$src/node/src/lib.rs" >"$o/node.rs"
cat >> "$o/node.rs" <<'RS'
pub fn cold_check(pool: &rayon_core::ThreadPool, quorum: &Quorum, chain: &Chain, state: &State) -> Out {
    pool.install(move || worker(quorum, *chain, state))
}

#[inline(always)]
fn worker(quorum: &Quorum, chain: Chain, state: &State) -> Out {
    let l1 = &state.l1;
    let Computed { v1, v2, x, hash, h2, .. } = compute(l1);
    let mut bytes = [0; 32];
    bytes.copy_from_slice(&quorum.hash.0);
    let quorum_hash = L1Hash(bytes);
    assert_eq!(hash, quorum_hash, "cold quorum l1 hash mismatch: computed={hash:?} quorum={quorum_hash:?}");
    let msg = make_msg(&MsgIn { round: l1.inner.round, hash: quorum.hash });
    check(chain, quorum, msg).unwrap();
    std::sync::LazyLock::force(&ENV);
    Out { v1, v2, x, h2 }
}
RS
sed -n '/^static ENV:/p' "$src/node/src/lib.rs" >>"$o/node.rs"
sed 's/node::entry();/black_box(node::cold_check as *const ());/' "$src/hl/src/main.rs" >"$o/driver.rs"
d="$2"/x86_64-unknown-linux-gnu/release/deps
target=x86_64-unknown-linux-gnu
flags=(--target "$target" --remap-path-prefix="$o=inner" --edition=2024 -C opt-level=3
    -C codegen-units=4 -C overflow-checks=yes -C save-temps --out-dir "$o"
    -L "dependency=$d" -L "dependency=$o" -C symbol-mangling-version=v0)
rustc +1.95.0 --crate-name l1 --crate-type rlib -C embed-bitcode=yes "${flags[@]}" "$o/l1.rs"
rustc +1.95.0 --crate-name node --crate-type rlib -C embed-bitcode=yes "${flags[@]}" --extern "l1=$o/libl1.rlib" --extern "rayon_core=$(echo "$d"/librayon_core-*.rlib)" "$o/node.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin -C linker=true --extern "l1=$o/libl1.rlib" --extern "node=$o/libnode.rlib" --extern "tikv_jemallocator=$d/libtikv_jemallocator.rlib" "$o/driver.rs"
