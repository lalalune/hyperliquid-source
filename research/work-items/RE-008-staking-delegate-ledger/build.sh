#!/bin/bash
# SPDX-License-Identifier: MIT
set -eu
p=$(realpath "$(dirname "$0")")
out=work/${1:?fresh output directory below work}
mkdir "$out"
patch --batch --fuzz=0 -s -o "$out/ledger.rs" research/work-items/RE-008-node115-staking-identity-batch-20/probe.rs "$p/ledger.patch"
cp "$p/caller.rs" "$out/"
cd "$out"
args=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=3)
rustc "${args[@]}" --crate-type=rlib --crate-name=p -Ccodegen-units=16 --emit=link,llvm-ir ledger.rs
caller=(rustc "${args[@]}" --crate-type=lib --crate-name=token_low -Crelocation-model=pie --extern p=libp.rlib)
"${caller[@]}" -Cllvm-args=-disable-branch-fold --emit=obj,llvm-ir caller.rs
ld -r -u change_delegation -o joined.o libp.rlib token_low.o
ld -r -o reverse.o token_low.o libp.rlib
"${caller[@]}" --emit=obj caller.rs -o folded.o
# Same request offsets but a different declaration order.
mkdir ordered
python3 - <<'PY'
from pathlib import Path
s = Path("ledger.rs").read_text()
i = s.index("    pub struct Request")
j = s.index("    /// The node refuses", i)
Path("ordered/ledger.rs").write_text(s[:i] + """    #[repr(C)]
    pub struct Request {
        pub op: Op,
        pub wei: Wei,
        pub now: Moment,
        pub user: Address,
        pub validator: Address,
        pub chain: Chain,
    }
""" + s[j:])
PY
rustc "${args[@]}" --crate-type=rlib --crate-name=p -Ccodegen-units=16 --out-dir ordered ordered/ledger.rs
rustc "${args[@]}" --crate-type=lib --crate-name=token_low -Crelocation-model=pie --extern p=ordered/libp.rlib \
    -Cllvm-args=-disable-branch-fold --emit=obj caller.rs -o ordered.o
sed 's/Rule::Unchecked(other as u64)/Rule::Unchecked(0)/; s/other =>/_ =>/' caller.rs >zero.rs
"${caller[@]}" -Cllvm-args=-disable-branch-fold --emit=obj zero.rs -o zero.o
sed 's/expiry < now/expiry <= now/' caller.rs >inclusive.rs
"${caller[@]}" -Cllvm-args=-disable-branch-fold --emit=obj inclusive.rs -o inclusive.o
# Controls requiring a synchronized change on both sides.
mkdir unit byval
sed 's/Unchecked(u64)/Unchecked/' ledger.rs >unit/ledger.rs
sed 's/other => Mode::Undelegate(Rule::Unchecked(other as u64))/_ => Mode::Undelegate(Rule::Unchecked)/' caller.rs >unit/caller.rs
sed -e 's/request: \&Request/request: Request/' -e 's/ = \*request;/ = request;/' ledger.rs >byval/ledger.rs
sed 's/change_delegation(\&Request/change_delegation(Request/' caller.rs >byval/caller.rs
for control in unit byval; do
    (
        cd "$control"
        rustc "${args[@]}" --crate-type=rlib --crate-name=p -Ccodegen-units=16 --emit=link,llvm-ir ledger.rs
        "${caller[@]}" -Cllvm-args=-disable-branch-fold --emit=obj,llvm-ir caller.rs
        ld -r -u change_delegation -o joined.o libp.rlib token_low.o
    )
done
