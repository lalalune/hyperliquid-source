set -euo pipefail
export LC_ALL=C
export RUSTUP_TOOLCHAIN=1.95.0
p=$(dirname "$0")
w=work/coll
mkdir -p "$w"
b=artifacts/node/115/hl-node
echo "RE-012 #3911 bash $0"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$p/collapse.rs"
rustc --version
objdump --version | sed -n '1p'
readelf -Wr "$b" | grep -E '^0+(64df9f8|64dfb50|64df4a0|64eb170) '
# Decode at indexed starts. Keep selected instructions, with bytes.
slice() {
    local end
    end=$(awk -v va="0x$1" '$1==va {print $2}' work/index/node-115-fde.tsv)
    echo "$1..$end"
    objdump -dw -Mintel --start-address="0x$1" --stop-address="$end" "$b" |
        sed -E 's/ <.*//;s/[[:space:]]+/ /g' | grep -E "^ ($2):"
}
slice 477cb30 '477cb(c2|c7|cc|d2)|477cc(06|16|1b|20|25|2a|30|39|3e|46|4b)|477cd(af|b2|b6|be|c6|ca)|477ce(50|54|77|7d|f3|f8)|477cf(00|06)|477d0(41|49|51|55|5d|60|64|68|6c|71|76|7b|80|85|8d|92|9a|a7)|477d1(0d|15|1d|21|27)'
slice 476be20 '476be(4b|55|5a|5f|6e|72|78|7d|8c|91|95|97|9b|bf|e3|f9)|476bf(18|1c|23|28|2d|37|3d)'
slice 4768da0 '4768e(18|2b|2f|33|37|3e|41|48|4e|50|52|56|59|83|88|8d|92|97|9c|b7|ba|c1|c7|c9|cb|d3|d6)'
slice 476cbd0 '476cc(80|84|8e)'
slice 47865b0 '47867(9a|9e|a2|ab|b2|b5|bc|c6|cf|d2)|4786(bf0|c9d|d5b)'
slice 477c6b0 '477c(6c3|6cb|6cf|6da|6e3|700|71c|72.|73.|74.|75.|76.|77.|78.|791|795|798|7b.|7c.|7d.|7e.|7f.|8[0-5].|863|871)'

echo 'Before (typed drain)'
git grep -nE 'type Delays|Option<Delays>' 016ecc764 -- src/net-utils/src/rw_lock.rs
for mode in first_wins key_only payload_only length_only after; do
    case "$mode" in
        first_wins) edit='/std::mem::swap/d' ;;
        key_only) edit='s/swap(incoming, retained)/swap(\&mut incoming.0, \&mut retained.0)/' ;;
        payload_only) edit='s/swap(incoming, retained)/swap(\&mut incoming.1, \&mut retained.1)/' ;;
        length_only) edit='s/incoming.0 != retained.0/incoming.0.len() != retained.0.len()/' ;;
        after) edit='' ;;
    esac
    sed "$edit" "$p/collapse.rs" > "$w/$mode.rs"
    rustc --edition 2021 --test -O "$w/$mode.rs" -o "$w/$mode"
    echo "$mode"
    status=0
    "$w/$mode" --test-threads=1 > "$w/$mode.log" || status=$?
    if [[ $mode == after ]]; then
        cat "$w/$mode.log"
        test "$status" = 0
        grep -q '4 passed' "$w/$mode.log"
    else
        test "$status" = 101
        grep ' FAILED$' "$w/$mode.log"
    fi
done

# Measure a concrete 24-byte payload, without linking the captured ELF.
cp "$p/collapse.rs" "$w/probe.rs"
cat >> "$w/probe.rs" <<'RS'
#[no_mangle]
pub fn probe(rows: &mut Vec<(String, [u64; 3])>) {
    collapse_runs(rows)
}
RS
for i in 1 2; do
    rustc --edition 2021 -O --crate-type lib --emit obj "$w/probe.rs" -o "$w/$i.o"
done
cmp "$w/1.o" "$w/2.o"
sha256sum "$w/1.o" "$w/2.o"
nm -S "$w/1.o" | grep ' T '
objdump -drw -Mintel "$w/1.o" | grep -E 'dealloc|bcmp|mov +edx,0x1'
