set -euo pipefail
mkdir -p work/i3928/model/src
p=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
q=research/work-items/RE-005-node115-error-drop-glue/candidate/src
m=work/i3928/model
cp research/work-items/RE-010-node115-error-drop-copies/Cargo.{toml,lock} $m/
sed 's/E0(\[u64; 11\])/E0([u128; 6])/;s/,E155,/,E155(Option<u64>),/' $q/tags.rs >$m/src/tags.rs
{ cat $q/lib.rs; sed '1,5d; /\/\/\/ 112 bytes/,/^#\[repr(C)\]/c\#[repr(C)]
s/UserError/Error/g;s/::NoSnapshot/::E155/g;s/::NotValidator/::E43/g' $p/probe.rs; } >$m/src/lib.rs
cd $m
echo '7a0cabebdcea6e5a93ede373be492c1eebc377f8f8b3a4f7d46574f6ea7b251a  src/lib.rs
ecc3a66f5cb437fedf2b6d59b3a095455940402094ac791dec734512c18d309f  src/tags.rs' | sha256sum -c -
if [[ ${1:-} != --reuse-deps ]]; then
    cargo +1.95.0 build --release --offline --locked --quiet
fi
