# RE-006 #3915 · Same-price size reductions and queue position

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on 970ef220acda6505bca816bdcd1d81b67ca85233 with the added test.
Refreshed base 4b288d6a84bf9fab9bb8b744fe571c29372d7ad1 has identical src.

## Observations

[Selected instructions](static.log) use ELF virtual addresses. Follow the
[ordinary hit](../modify-builder/README.md) with the flag set, matching
owner, side and reduce-only, kind 2 and no parent. At 23e7893 through
23e78ee the guards reach the clone without comparing sizes or prices.
The returned live tag 1 passes 2c26ed7. From 2c273ba to the reason-2
removal at 2c27564 the only branch is the tag-2 skip at 2c27541.
The [priority trace](../cancel-expiry/README.md) connects zero at 2c277b1
to the unequal branch at 23ee916.

The zero successor at 23ee99f reaches callee RSP+440 (six pushes, return
address and 408 hex locals). On normal addition, 23cd31c takes 23cd3b1.
It saves the level's old tail pair +10/+18 and clears R8, saved at +28.
On free-slot reuse, 23cd5ac thus falls through to installing R12 as
tail at 23cd5b8. With a live predecessor, 23cd5f7 and 23cd5ff write
the new index and present tag to that predecessor's forward link.
The ordinary cursor already present at 23ee9d2 survives.

## Interpretation and controls

For a successful noncrossing perpetual Alo replacement at the same price,
the surviving peer therefore comes first. The existing Book implementation
already does this. The test covers 4 to 3, 4 and 5 lots with ordinary and
priority-7 originals, current window, one ordinary peer and fresh OID.
[Before](before.log), all five adversarial tests accept an injected
in-place shrink in an ignored copy. Adding this test catches FIFO [1,2]
instead of [2,3] on the first reduction. [After](after.log), the unmodified
implementation passes all six cases and all 44 crate tests.

Assume successful conversion, normal helper returns and valid links.
No conclusion about internal fill adjustments, spot, triggers, expiry
boundaries or other codegen copies. Next check the spot lookup guards.
No target execution, byte equivalence or gate change.

## Replay

From root after make index fde-index in a disposable checkout. GNU objdump
2.42, stable Cargo and rustc 1.97.1. Symbol suffixes and trailing space
stripped, no operand masks. Test thread order and IDs may vary.

```bash
set -e
b=artifacts/node/115/hl-node
d=research/work-items/RE-006-node115-priority-level-and-books/modify-quantity
trace() {
    row=$(grep "^0x$1\b" work/index/node-115-fde.tsv)
    echo "$row"
    objdump -dw -Mintel --start-address="0x$1" --stop-address="$(echo "$row" | cut -f2)" "$b" |
        sed -E 's/ <.*//;s/[[:space:]]+$//' | grep -E "$2"
}
{
    echo "RE-006 #3915 Linux x86-64 node #115"
    echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
    sha256sum "$b"
    objdump -V | head -1
    trace 23e7280 '^ 23e(7638|764d|789.|78[ab].|78c0|78e[58ae]|78f[36]):'
    trace 2c26ca0 '^ 2c26e(cd|d2|d7|db):|^ 2c27(3ba|4..|5[0-6].):.*(rcx|call|j[a-z]+ |r9d)|^ 2c27(7b1|80f):'
    trace 23ebea0 '^ 23ee(8fd|90e|916|97e|99f|9ca|9d.|9e[48]):'
    trace 23cd2d0 '^ 23cd(2da|2e1|30c|318|31c|3b1|3b5|3ba|3be|3c6|3c9|3ff|483|488|4a7|4ca|4cd|5a6|5ac|5b2|5b8|5c0|5c4|5c9|5d3|5d5|5e3|5ea|5f7|5ff):'
} > "$d/static.log"
set -e
s=src/node115-orderbook
w=work/q3915
t=tests/adversarial_matching.rs
d=research/work-items/RE-006-node115-priority-level-and-books/modify-quantity
mkdir -p "$w/book" "$d"
cp -r "$s"/{Cargo.toml,Cargo.lock,src,tests} "$w/book/"
for dep in $(awk -F'"' '/^name = "node115-/{print $2}' "$s/Cargo.lock"); do
    [[ $dep == node115-orderbook ]] || ln -sfn "$PWD/src/$dep" "$w/$dep"
done
git show 970ef220acda6505bca816bdcd1d81b67ca85233:$s/$t > "$w/book/$t"
export CARGO_TARGET_DIR="$PWD/$w/target"
run_book() { cargo +stable test --locked --offline --quiet --manifest-path "$1/Cargo.toml" "${@:2}"; }
sed -i '/pub fn modify_order(/,/let cancelled = self/ { /let cancelled = self/i\
        if let Some(old) = self.get_order(req.old_oid).cloned()\
            && old.limit_px == req.new_limit_px && req.new_sz.raw() < old.sz.raw() {\
            self.reduce_resting_size(old.oid, Sz(old.sz.raw() - req.new_sz.raw()), sink).unwrap();\
            return Ok((old, InsertOutcome { status: OrderStatus::Resting { oid: req.old_oid, remaining: req.new_sz }, fills: vec![], cancelled_resting: vec![] }));\
        }
}' "$w/book/src/matching.rs"
{
    cargo +stable -V
    rustc +stable -V
    sha256sum "$s/Cargo.lock" "$w/book/src/matching.rs" "$w/book/$t"
    echo 'Base tests with in-place reduction mutation'
    run_book "$w/book" --test adversarial_matching
    cp "$s/$t" "$w/book/$t"
    echo 'Extended tests with identical mutation'
    rc=0
    run_book "$w/book" --test adversarial_matching || rc=$?
    echo "exit=$rc"
    test "$rc" = 101
} > "$d/before.log" 2>&1
{
    sha256sum "$s/src/matching.rs" "$s/$t"
    run_book "$s" --test adversarial_matching same_price_modify
    run_book "$s"
    echo "exit=$?"
} > "$d/after.log" 2>&1
```
