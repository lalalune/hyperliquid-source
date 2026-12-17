set -euo pipefail
q=$(dirname "$0")
w=work/release-ledger
mkdir -p "$w"
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
sha256sum artifacts/node/115/hl-node src/exchange/{Cargo.lock,src/perp_rest_risk.rs} "$q"/../{compare.rs,verify.py} tools/x86_115.py
python3 -B "$q/reference.py" | tee "$w/out"
for span in 4487e84:4487ea4 4487edc:4487f41 4483c06:4483c14 4483f82:4484022 44840f8:448410a 4484261:44842c1; do
 objdump -d -Mintel --start-address=0x"${span%:*}" --stop-address=0x"${span#*:}" artifacts/node/115/hl-node | sed 's/[[:space:]]*$//'
done
sed -n 's/^input //p' "$w/out" > "$w/in"
sed -n 's/^target //p' "$w/out" > "$w/ref"
test "$(wc -l < "$w/ref")" = 52
sed -e '1,2d;3i use exchange::{
  34,36s/vec!\[\]/Default::default()/
  78,80d
  134,186c\
        ch.margin.table_ids = vec![50; 2];\
        if tier >= 0 {\
            ch.margin.trade_tiers.insert(50, vec![exchange::perp_trade_limits::TradeTier {\
                margin: exchange::clearinghouse::margin_user_state::MarginTier { lower_bound: 0, max_leverage: tier as u8, maintenance_deduction: 0 }, cap: None }]);\
        }\
        let mut logs: Vec<RestOverflow> = Vec::new();\
        #[cfg(after)] ex.release_perp_rest(asset, user, Side::from_raw_byte(side as u8), Px(price as u64), exchange::assets::Sz(requested as u64), |e| logs.push(e)).unwrap();
  187s/index/house/
  191,194c\
            .clearinghouse;\
        let index = &house.margin.leverage_index;\
        let funding = &house.funding.leverage_users;\
        let holder = index.get(&user).or_else(|| funding.get(&user));
  s/{code} //;s/index.len()/index.len()+funding.len()/
  224,$d' "$q/../compare.rs" >"$w/main.rs"
for profile in debug release; do
 args=(--offline --locked --manifest-path src/exchange/Cargo.toml)
 opt=0
 if [[ $profile == release ]]; then args+=(--release); opt=3; fi
 cargo build "${args[@]}"
 lib=src/exchange/target/$profile
 for owner in margin funding; do
   cp "$w/main.rs" "$w/probe.rs"
   if [[ $owner == funding ]]; then sed -i 's/ch.margin.leverage_index.insert/ch.funding.leverage_users.insert/' "$w/probe.rs"; fi
   sha256sum "$w/probe.rs"
   rustc --edition=2021 -A unused --cfg "${1:-after}" -Copt-level=$opt --extern exchange="$lib/libexchange.rlib" -L dependency="$lib/deps" "$w/probe.rs" -o "$w/run"
   "$w/run" < "$w/in" | tee "$w/result"
   paste "$w/ref" "$w/result" | awk -F '\t' -v mode="$profile-$owner" '$1!=$2{n++} END{print mode,"mismatches",n+0,"of",NR}'
   if [[ ${1:-} == before ]]; then ! cmp -s "$w/ref" "$w/result" || exit 1
   else cmp "$w/ref" "$w/result"; fi
 done
done
