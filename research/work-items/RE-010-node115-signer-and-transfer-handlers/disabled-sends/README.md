# RE-010 #3924 · SubAccountSpotTransfer error precedence

Linux x86-64 #115, action-dispatch, base f02eb655da3771f6bc12b636cf7137cbe99472c9.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Review lead 7adac285933c50483f273e3400e0e67514ae64f7 was inspected only.

## Static evidence

[target.txt](target.txt) records selected linked VAs in the signed ELF.
Central arm 33 calls 0x2c186f0 at 0x2bdab14. After the 0x1a2 check,
a nonzero byte at +0x42ac writes 0x108 at result +0x10 and jumps to
0x2c18b68 to set tag 0x0f and return. Only zero reaches 0x2c18b09.
There, class 4 at returned +0x3c with +0x7b8 clear selects 0x185.
Using the parent packet's field mapping, disabled sends outrank caller
class rejection. Both paths bypass the ownership and forwarding helper.
Earlier admission side effects and downstream balance changes remain untested.

From the repository root after make doctor verify and make index fde-index,
check the signature result and reproduce the instruction rows with GNU objdump 2.42.

```sh
sha256sum artifacts/node/115/hl-node
grep -w 0x2c186f0 work/index/node-115-fde.tsv research/work-items/RE-010-node115-dispatch-switches/arms.tsv
for r in 2bdab04:2bdab19 2c189d9:2c18a03 2c18aee:2c18b2e 2c18b62:2c18b7e; do
  objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node | grep '^ '
done
```

## Mutation control

[results.txt](results.txt) contains offline test stdout in run order.
Use a disposable checkout of this change. Rustup could not provision
the pinned 1.95.0 here, so these runs use installed stable rustc 1.97.1
and Cargo 1.97.1. Dependency warnings on stderr are omitted.

```sh
export RUSTUP_TOOLCHAIN=stable
f=src/action-dispatch/src/transfers.rs
t=src/action-dispatch/tests/transfers.rs
check_transfers() {
  cargo test -q --locked --offline --manifest-path src/action-dispatch/Cargo.toml --test transfers -- --test-threads=1
}
git show f02eb655da3771f6bc12b636cf7137cbe99472c9:"$t" > "$t"
check_transfers
sed -i '190i\                ctx.check_transfer_class(&original)?;
193d' "$f"
check_transfers
git restore -- "$t"
check_transfers
git restore -- "$f"
check_transfers
```

The swap survived 12/12 base tests. Only the new test failed on the
mutant (389 instead of 264, exit 101). Restoring the implementation
passed 13/13. The same registered pair and amount exercise both error
paths by changing only the send flag. No target execution, byte comparison
or gate change. A separate question is which pre-guard writes persist on rejection.
