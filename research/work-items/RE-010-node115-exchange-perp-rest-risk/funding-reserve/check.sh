set -euo pipefail
q=$(dirname "$0")
w=work/funding-reserve
parent=research/work-items/RE-010-node115-exchange-perp-trade-limits
mkdir -p "$w"
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
sha256sum artifacts/node/115/hl-node src/exchange/{Cargo.lock,src/perp_trade_limits.rs,src/perp_rest_risk.rs} "$q"/{reference.py,../verify.py} "$parent"/{compare.rs,verify.py} tools/x86_115.py
python3 -B "$q/reference.py" | tee "$w/out"
for span in 4487623:4487629 448782c:4487839 44840f8:448410a; do
 objdump -d -Mintel --start-address=0x"${span%:*}" --stop-address=0x"${span#*:}" artifacts/node/115/hl-node | sed 's/[[:space:]]*$//'
done
sed '36,37s/vec!\[\]/Default::default()/;s/ch.margin.leverage_index.insert/ch.funding.leverage_users.insert/
s/let index = \&ex/let house = \&ex/
s/            .clearinghouse$/            .clearinghouse;/
 /^            \.margin$/,/let holder = index.get/c\
        let index = \&house.margin.leverage_index;\
        let funding = \&house.funding.leverage_users;\
        let holder = index.get(\&user).or_else(|| funding.get(\&user));
s/index.len()/index.len() + funding.len()/' "$parent/compare.rs" > "$w/main.rs"
sha256sum "$w/main.rs"
sed -n 's/^input //p' "$w/out" > "$w/in"
sed -n 's/^target //p' "$w/out" > "$w/ref"
test "$(wc -l < "$w/ref")" = 40
for profile in debug release; do
 args=(--offline --locked --manifest-path src/exchange/Cargo.toml)
 opt=0
 if [[ $profile == release ]]; then args+=(--release); opt=3; fi
 cargo build "${args[@]}"
 lib=src/exchange/target/$profile
 rustc --edition=2021 -Copt-level=$opt --extern exchange="$lib/libexchange.rlib" -L dependency="$lib/deps" "$w/main.rs" -o "$w/run"
 "$w/run" combined < "$w/in" | tee "$w/$profile"
 paste "$w/ref" "$w/$profile" | awk -F '\t' -v mode="$profile" '$1!=$2{n++} END{print mode,"mismatches",n+0,"of",NR}'
 if [[ ${1:-} == before ]]; then ! cmp -s "$w/ref" "$w/$profile" || exit 1
 else
   cmp "$w/ref" "$w/$profile"
   cargo test "${args[@]}" --test trading -- --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/; /^$/d'
 fi
done
