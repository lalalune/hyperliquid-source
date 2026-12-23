set -eu
mkdir -p "$1"
cp src/node115-event-context-id/ledger_append.rs "$1/ledger.rs"
cd "$1"
# Keep the generic allocator path shared in this code generation probe.
cat >>ledger.rs <<'RS'
pub fn reserve_probe(v: &mut Vec<Entry>, n: usize) {
    v.reserve(n);
    v.reserve_exact(n);
}
RS
rustc --edition 2021 -O -Coverflow-checks=yes -Cllvm-args=-inline-threshold=100 -Ccodegen-units=16 --crate-type=rlib ledger.rs
echo 'extern crate ledger; fn main(){std::hint::black_box(ledger::append as fn(&mut Vec<ledger::Entry>,ledger::Entry));}' > main.rs
rustc -O main.rs --extern ledger=libledger.rlib -o linked
