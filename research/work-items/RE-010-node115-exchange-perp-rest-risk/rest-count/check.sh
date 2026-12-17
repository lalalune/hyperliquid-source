set -euo pipefail
q=$(dirname "$0")
m=$q/../../RE-010-node115-exchange-perp-match-entry
w=work/rest-count
mkdir -p "$w"
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
bin=artifacts/node/115/hl-node
sha256sum "$bin" "$m"/{compare.rs,verify.py} tools/x86_115.py src/exchange/{Cargo.lock,src/perp_rest_risk.rs,src/perp_match_entry.rs}
for span in 23eeb99:23eebd3 23d0226:23d0279 23fcb20:23fcbf7 23f6680:23f6759 23ede73:23ede78; do
 objdump -d -Mintel --start-address=0x"${span%:*}" --stop-address=0x"${span#*:}" "$bin" | sed 's/[[:space:]]*$//'
done
python3 -B "$q/reference.py" "$m" | tee "$w/data"
sed -n 's/^input //p' "$w/data" > "$w/in"
sed -n 's/^target //p' "$w/data" > "$w/ref"
test "$(wc -l < "$w/ref")" = 24
sed -e 's/asset.0 as u32, 1/asset.0, 1/;31,35s/vec!\[\]/Default::default()/; /for (s, level)/i\        house.margin.terms.insert((user,asset),exchange::margin_acceptance::PositionTerms{leverage:10,table_id:50});
/let result = ex.enter_perp_match/,$d' "$m/compare.rs" >"$w/main.rs"
cat "$q/cycle.rs" >>"$w/main.rs"
sha256sum "$w/main.rs"
for mode in debug release; do
 args=(--offline --locked --manifest-path src/exchange/Cargo.toml)
 opt=0
 if [[ $mode == release ]]; then args+=(--release); opt=3; fi
 cargo build "${args[@]}"
 lib=src/exchange/target/$mode
 rustc --edition=2021 -Copt-level=$opt --extern exchange="$lib/libexchange.rlib" -L dependency="$lib/deps" "$w/main.rs" -o "$w/test"
 "$w/test" <"$w/in" | tee "$w/actual"
 paste "$w/ref" "$w/actual" | awk -F '\t' -v mode="$mode" '$1!=$2{n++} $2!=""{split($1,a," ");split($2,b," ");if(a[2]!=b[2])k++} END{print mode,"mismatches",n+0,"of",NR,"admission",k+0}'
 if [[ ${1:-} == before ]];then ! cmp -s "$w/ref" "$w/actual" || exit 1; else cmp "$w/ref" "$w/actual"; fi
done
