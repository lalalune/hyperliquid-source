#!/usr/bin/env bash
set -euo pipefail
d=$(dirname "$0")
out=${1:?existing build directory under work}
target=x86_64-unknown-linux-gnu
export CARGO_TARGET_DIR="$PWD/$out/deps" CARGO_BUILD_JOBS=4
deps="$CARGO_TARGET_DIR/$target/release/deps"
libraries() {
    args=()
    for name in "$@"; do
        libs=("$deps"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1 && test -f "${libs[0]}" || exit 1
        args+=(--extern "$name=${libs[0]}")
    done
}
flags=(--remap-path-prefix="$out=pretty-approvals" --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" -L "dependency=$deps")
libraries node115_alt_trading_action_serialize serde rmp_serde rmp tikv_jemallocator
mkdir "$out/control"
sed -e '/pub proof: Signature,/d;/pub tx: EthTxHash,/d;/impl Serialize for GovChoice {/{n;s/inline(never)/inline/;}' \
    "$d/driver.rs" >"$out/control/driver.rs"
sha256sum "$out/control/driver.rs"
rustc +1.95.0 "${flags[@]}" -Clto=thin --crate-name tagged_arm_rmp \
    --extern "serde_json=$out/libserde_json.rlib" "${args[@]}" -L "dependency=$CARGO_TARGET_DIR/release/deps" \
    --out-dir "$out/control" "$out/control/driver.rs" -Ccodegen-units=16 -Cllvm-args=-inline-threshold=250
python3 -B - "$out/control/tagged_arm_rmp" <<'PYEND'
from elftools.elf.elffile import ELFFile
import sys
with open(sys.argv[1], "rb") as stream:
    symbols = list(ELFFile(stream).get_section_by_name(".symtab").iter_symbols())
for name, size in (("ValidatorSignWithdrawal", 703), ("VoteEthFinalizedWithdrawal", 690),
                   ("GovVote", 505), ("ApproveAgent3", 493), ("ApproveBuilderFee", 501),
                   ("UserSetAbstraction", 599)):
    sym, = [s for s in symbols if name + "Action$GT$9serialize" in s.name and s["st_size"]]
    print(name, sym["st_size"])
    assert sym["st_size"] == size
PYEND
