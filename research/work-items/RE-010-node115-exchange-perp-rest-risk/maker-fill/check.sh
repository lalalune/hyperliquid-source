set -euo pipefail
q=$(dirname "$0")
w=work/maker-fill
mkdir -p "$w"
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
sha256sum artifacts/node/115/hl-node src/node115-orderbook/src/{books,matching}.rs src/exchange/{Cargo.lock,src/perp_rest_risk.rs} "$q"/../{compare.rs,verify.py} tools/x86_115.py
sha256sum tools/book_slab_link_115.py "$q/../cancel-release/reference.py"
sed -e 's@Path(__file__).resolve().parents\[1\]@Path(sys.argv[1]).resolve()@' \
    -e '/# Model the inserted/r '"$q"'/fill.py' \
    -e '44,47d;49d; /^cpu =/,$d' \
    "$q/../cancel-release/reference.py" > "$w/reference.py"
cat "$q/cases.py" >> "$w/reference.py"
python3 -B "$w/reference.py" "$q/.." | tee "$w/out"
for span in 23ed1d7:23ed238 25da3e0:25da41b 25da4ab:25da4e4 23ed5c9:23ed673 23edad3:23edaee 23edbc9:23edbe4 23edc39:23edd18 23d0226:23d0263 23cd2d0:23cd318 23edf96:23ee011 23ee1e8:23ee210 23ee97e:23ee9cf 23ce44d:23ce47a 23ce4ca:23ce524 23cf538:23cf591 23cf9d6:23cf9f4 23cfae0:23cfaf9 23cfc92:23cfcad 23cfe64:23cfeb0 23d0263:23d02a2; do
 objdump -d -Mintel --start-address=0x"${span%:*}" --stop-address=0x"${span#*:}" artifacts/node/115/hl-node | sed 's/[[:space:]]*$//'
done
sed -n 's/^input //p' "$w/out" > "$w/in"
sed -n 's/^target //p' "$w/out" > "$w/ref"
test "$(wc -l < "$w/ref")" = 48
sed -e '1,2d;3i use exchange::{
  34,36s/vec!\[\]/Default::default()/
  78,80d
  83s/present]/present,filled]/
  83s/;21/;22/
  186r '"$q"'/cycle.rs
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
