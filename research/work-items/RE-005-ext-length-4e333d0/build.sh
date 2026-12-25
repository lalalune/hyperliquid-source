#!/usr/bin/env bash
set -eu
base=research/work-items/RE-005-ext-reader-4e2f7a0
variant=$(mktemp -d work/length.XXXXXX)
case ${2:-inline} in
    inline) sed 's/-Ccodegen-units=4$/-Ccodegen-units=4 -Cllvm-args=-inline-cold-callsite-threshold=60/' "$base/build.sh" > "$variant/build.sh" ;;
    control) cp "$base/build.sh" "$variant/build.sh" ;;
    *) exit 2 ;;
esac
sed 's/E::invalid_length(i, \&visitor)/E::invalid_length(i, \&format!("exactly {N} bytes").as_str())/' "$base/probe.rs" >"$variant/probe.rs"
grep -Fq 'format!("exactly {N} bytes")' "$variant/probe.rs"
sed -i '/^        struct FixedVisitor/d; /^impl.*Deserialize.*for FixedBytes/i struct FixedVisitor<const N: usize>;' "$variant/probe.rs"
sed -i '/^fn main()/a\    rmp_serde::decode::retain::<FixedVisitor<32>>();' "$variant/probe.rs"
cat >"$variant/retain.rs" <<'RS'

pub fn retain<V: Visitor<'static>>() {
    type Ext = ExtDeserializer<'static, ReadRefReader<'static, [u8]>, DefaultConfig>;
    std::hint::black_box(V::visit_seq::<Ext> as fn(V, Ext) -> Result<V::Value, Error>);
}
RS
sed -i '/^export CARGO_TARGET_DIR/i cat "$here/retain.rs" >>"$out/rmp/src/decode.rs"' "$variant/build.sh"
bash "$variant/build.sh" "$1" drop
