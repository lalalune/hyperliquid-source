#!/bin/bash
# the build of RE-001-node115-l1-vault-json (state-json-readers harness, serde_json 1.0.152, 12 units, no default lockup), cross compiled
h=$T/vj-tree/work/vj/harness; mkdir -p $T/vj-tree/work/vj; ln -sfn $PWD/research $T/vj-tree/research; ln -sfn $PWD/src $T/vj-tree/src
cp -R $W/RE-001-node115-state-json-readers/harness $h
sed -i 's@../../RE-001-@../../../research/work-items/RE-001-@; s@"../../../../src@"../../../src@' $h/Cargo.toml
sed -i 's@node-runtime/vendor/serde_json-1[.]0[.]154@global-constants/vendor/serde_json-1.0.152@g; s/1[.]0[.]154/1.0.152/g' $h/{Cargo.toml,Cargo.lock,l/Cargo.toml,b/Cargo.toml}
for v in a b; do
  [ $v = b ] && sed -i '/default = "default_lockup"/d' $h/l/src/trackers.rs
  RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo build --release --offline --locked --target x86_64-unknown-linux-gnu --config "profile.release.package.alt_state_decode.codegen-units=12" --manifest-path $h/Cargo.toml --target-dir $PWD/$O/$v
done
