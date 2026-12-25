# RE-012-i11358-abstraction-pass-unified: what #115's pass `0x2c37ee0` does after a class write to mode 3

- Component ID: RE-012 `hl-node` integrated node ([#11358](https://github.com/lalalune/hyperliquid-source/issues/11358)), action execution.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` `b674b25ab2`. No reference source for the node.
- Claim status: observation for the interpreted calls in `observations.txt` and `vectors.tsv`; inference where labelled.
- Scope included: `0x2c37ee0` (FDE `0x2c37ee0..0x2c38bbe`) called with last argument 5, from entry to return, together
  with the collector `0x23616f0` (FDE `..0x23619f3`), its iterator `0x22b4d20` (FDE `..0x22b4eae`), the vector growth
  `0x231e050` and its finish `0x231dc90`.
- Scope excluded: the bodies of the move `0x2a83ef0` and the per-reserve step `0x2a88380` (hooks), mode 2 and modes above
  4, the other selections of the jump table `0x60a78c` (last arguments 0 to 4 and 6), every byte window and every
  progress gate.

## Question

[RE-012-i11358-account-class-transitions](../RE-012-i11358-account-class-transitions/README.md) found that the class
setter `0x2c767d0` calls `0x2c37ee0(exchange, account, mode, 5 if mode is 3 else 6)` after every write except mode 1,
and left open "`0x2c37ee0` with 5 and 6". What does the call with 5 do?

For 6 (mode 4) the question is already answered by a different caller: the borrow-lend step calls `0x2c37ee0` at
`0x2be7d17` with RDX = 4 and RCX = 6, the same two arguments, and
[RE-010-node115-backstop-repayment](../RE-010-node115-backstop-repayment/README.md) interprets that call for the
liquidator. This packet does not repeat it, and does not claim that the result holds for other accounts.

## Observations

Arguments: RDI exchange, RSI the account (20 bytes, by pointer), DL mode, RCX the selection (jump table `0x60a78c`, entry 5
is `0x2c380bd`).

1. **Selection (`0x2c380bd`).** The perpetual DEX records (+0x7c8, count +0x7d0, stride 0x510) are walked through
   `0x23616f0`/`0x22b4d20` with a closure that holds a pointer to the mode. Below mode 2 a record yields nothing. For
   modes 3 and 4 every record yields the pair (0, record +0x50). The collector builds a vector of 16-byte pairs, starting
   with capacity 4 and growing through `0x231e050`.
2. **Below mode 2** the vector is freed and the pass returns.
3. **Mode 3 (`0x2c38697`).** For each pair, in record order, the index (+0x50 of the record that yielded it) selects the
   record at that index. Its +0x58 is the collateral. An index not below the count reaches the unwrap at `0x2c38a0c`
   (43-byte message, word `0x156`); the in-range path drops that unused word through `0x44e0810`. Then
   `0x2a83ef0(out, exchange, account, collateral, 1, index, None, 0)` is called (`0x2c3872e`). A reply other than
   `0x1a2` is dropped through `0x2aae850` (`0x2c387b2`) and the loop goes on; a reply of `0x1a2` goes straight to the next
   pair.
4. **Mode 4 with 5 (`0x2c38220`)**, which the setter does not use: the same lookup (unwrap at `0x2c389db`) and
   `0x2a88380(exchange, account copy, collateral, 1, index, impl_abstraction.rs:407:40)` per pair (`0x2c38290`).
5. Every allocation is released before the return in every case.

Inference: record +0x50 is the DEX's own index and +0x58 its collateral token, as in the transitions packet's reading of
the same records. The amount argument of `0x2a83ef0` is `None`. What the move then does (for example whether the
whole collateral balance goes to spot) is a question about `0x2a83ef0`, which is hooked here.

## Method

`verify.py` runs the target's own bytes in `tools/x86_115.py` for 101 cases:
- 0 to 5 records with modes 0, 1, 3 and 4 and several move outcome patterns;
- all six permutations of three index fields, to show that the index and not the position selects the record;
- a repeated index;
- out-of-range indexes 2, 3 and 2^63 for modes 3 and 4.

Hooks check their arguments, including both stack arguments of `0x2a83ef0` and the
Location `0x644d810` of `0x2a88380`. The allocator hooks check that each release matches an allocation and that nothing
is left. Every result equals `model()`.

Nine one-byte changes to the target are each detected (`observations.txt`): the mode 3/4 test of the pass, the mode 4
branch, the move's fourth argument, both collateral offsets, the move success test, the iterator's mode tests and the
record stride.

## Implementation

`src/hl-node/src/block_actions/account_class.rs` gains `dex_pass(mode, dexes)`, which returns the ordered `PassCall`s
(`Move` for mode 3, `Step` for mode 4), or `PassFault::Panic { before }` / `PassFault::NotInterpreted`. Its test reads
`vectors.tsv` and checks every row:
- the calls;
- the panics, with the number of calls made before each;
- that each dropped error follows a failed move.

Four source faults each fail that test (`offline.log`):
- the position used instead of the index field;
- mode 4 moving;
- mode 3 selecting nothing;
- an out-of-range index being skipped.

`hl-node` still refuses blocks with a transition. The move and step bodies are not reconstructed, and hl-node has no
persisted class store.

## Reproduce

```sh
p=research/work-items/RE-012-i11358-abstraction-pass-unified
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_HOME=$(mktemp -d) CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib -- account_class abstraction
(cd $p && sha256sum -c MANIFEST.sha256)
```

Tools: Python 3.12.3, GNU objdump 2.42 (for reading only), rustc 1.95.0. `verify.py` takes about 8 s.

## Limitations

- `0x2a83ef0` and `0x2a88380` are hooks; what they change for an arbitrary account is open.
- Mode 2, modes above 4 and the other selections are not interpreted. The mode 2 path (records with index 0 skipped,
  `0x2c387bc` loop) was not reached.
- Next question: `0x2a83ef0` with (collateral, 1, dex, None, 0) for an account that is not the liquidator, and
  `0x2a88c90`.
