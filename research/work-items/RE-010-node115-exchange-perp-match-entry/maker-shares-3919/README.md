# RE-010 #3919 · Recover the builder from a perpetual order core

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Follow-up to `8108200e1f4f3dfdae7ea4cf45558560466a20a9` (JSON slab path).
[Offline output](offline.log) gives source revisions, hashes and commands.

## Restore boundary

The engine's local binary ledger cannot recover this value. In
`src/hl-node/src/ledgers.rs`, `book_row` maps open orders through `order_row`.
[The collision probe](collision.rs) changes only the builder and produces
equal tuples. Both encode identically and `order_record` supplies None.
`perp_ledger::batch` rejects builders. The named ABCI checkpoint delegates
the exchange book payload to the caller. No JSON core enters this ledger.
The probe failure remains expected. Adding fields to the local tuple would
change canonical ledger bytes.

The independent Rust function `perp_ledger::builder_from_json_core` takes
the bytes of the JSON **c object** in an occupied order. It returns the
slab's existing Option<OrderBuilder>. The positive test recovers exactly
the recipient, fee and ordered shares lost by the probe from the corresponding
JSON fields. Repeated addresses remain separate. No new persistence schema,
action admission, matching or restart behavior.

## Evidence

[Selected raw instructions](static.log) use ELF VAs, executable file offset
VA minus 0x1000 and rodata offset equal to VA. FDEs bound linear decoding.
No masks. The prior trace was rerun from Git on this artifact and agreed
apart from its script path. The key tables route b and i to tag 6. The
unseen marker becomes the null marker at 0x3fe3555. Repeating the key
after null also reaches the duplicate exit at 0x3fe41aa.

* 0x36ae3c7 skips s for count zero. 0x46431a6 loads pointer and count,
  writes an array and calls 0x36acca0 per 32 bytes. The object keys resolve
  to b and s. The address starts at +8 with length 20 and the unsigned
  word at +0 uses the same writer as fee f. A shifted stride fails comparison.
* 0x411d95f reads s through 0x3fbe4e0 and 0x38ac6b0. The latter calls
  0x40b1dc0 with the name SubBuilder and appends at count << 5.
  0x40b201c and 0x40b208b distinguish b and s. Missing and duplicate
  exits resolve to the same two keys. The successful result puts s at
  +8 and b at +16 after the result tag. The vector removes that tag.
  The positional child branches also read address then integer.
  0x411e14d defaults missing outer s to an empty vector.
* Both integer fields reach 0x3ef2dc0. 0x3ef251f limits the last digit
  to 5 at the maximum quotient. Both address destinations start zeroed.
  0x3fbc28a strips optional lowercase 0x before the exact doubled width
  check. Relocation 0x64e0bd0 leads to 0x2eabce0. Mask 0x100002600
  skips tab, LF, CR and space after width checking. Only complete pairs
  write bytes. The string reader accepts success tag 2 without checking
  the returned count again. These are static inferences.

## Reproduce

From repository root with the verified artifact and existing Cargo.lock.

```sh
make index fde-index
q=research/work-items/RE-010-node115-exchange-perp-match-entry/maker-shares-3919
python3 -B "$q/trace.py" >work/shares3919.log
cmp work/shares3919.log "$q/static.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
export CARGO_TARGET_DIR=$PWD/work/re3919-target
cargo +stable test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib -- perp_ledger:: ledgers::
```

For the negative control append collision.rs to ledgers.rs in a disposable
base checkout and run the exact filter in offline.log. Logs retain test
output only, omitting dependency build warnings. An initial two-filter
command needed Cargo's `--` separator before the filters. No captured
execution, build equality, native error parity, whole-core validation or
gate claim. Next trace the MessagePack child at the state reader's
0x422e6aa branch before attempting checkpoint integration.
