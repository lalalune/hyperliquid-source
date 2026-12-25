#!/usr/bin/env bash
# The reader with an inner text newtype, with and without a second use of that newtype.
set -euo pipefail
name=${1:?build name}
[[ "$name" != */* && "$name" != "." && "$name" != ".." ]]
base=work/$name
P=research/work-items/RE-009-i3910-archive-decoders
A=research/work-items/RE-008-alt-state-type-decoders
mkdir -p "$base/coin/harness"
cp -R "$A/harness/misc" "$base/coin/harness/"
file="$base/coin/harness/misc/l/src/lib.rs"
sed -i -e 's/pub struct Coin(pub String);/pub struct Coin(pub Name);/' \
       -e '/^pub fn exercise_all(b: /a\    black_box(text as fn(_) -> _);' "$file"
cat >> "$file" <<'RS'
#[derive(De)]
pub struct Name(pub String);

fn text<'a>(input: serde::__private229::de::Content<'a>) -> Result<String, serde_json::Error> {
    String::deserialize(serde::__private229::de::ContentDeserializer::new(input))
}
RS
for label in isolated sibling; do
    if [[ "$label" == sibling ]]; then
        sed -i '/black_box(text as fn/a\    black_box(sibling as fn(_) -> _);' "$file"
        cat >> "$file" <<'RS'

#[derive(De)]
pub struct Pair(pub Name);
fn sibling<'a>(input: serde::__private229::de::Content<'a>) -> Result<Pair, serde_json::Error> {
    Pair::deserialize(serde::__private229::de::ContentDeserializer::new(input))
}
RS
    fi
    bash -c "$(sed -e "s|^A=.*|A=$base/coin|" -e 's/for variant in evm misc/for variant in misc/' \
                   -e '/^# Keep archive-bin/,$d' "$P/build.sh")" "$P/build.sh" "$base/coin"
    mkdir "$base/$label"
    cp "$base/coin/misc/x86_64-unknown-linux-gnu/release/deps/"*.rcgu.o.rcgu.o "$base/$label/"
done
