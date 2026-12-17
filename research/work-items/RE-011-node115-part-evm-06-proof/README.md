# RE-011 #3918 · part-evm-06 · ordered parent accounting

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The exact tested revision is the single submission commit containing this packet.

## Scope and prior evidence

The dependency-free Rust 2021 crate in `src/node115-child-reserve-fold` has
a two-word fold and embedded endpoint tests in lib.rs. tests/adversarial_115.rs
checks the status partition and saturation. Neither previously carried parent
gas or refund. src/evm depends on this crate by path and re-exports the old
fold. The new settle API composes it locally. tests/settlement.rs checks
competing overflows, exact gas capacity and status 21.

See RE-011-node115-child-reserve-fold for reserve arithmetic and
RE-011-node115-child-result-install for intervening output handling.
The new question is which accounting writes have occurred at each overflow edge.

## Observations

The actual .eh_frame entry at 0x115cfa0 covers [0x2962aa0,0x296754d),
matching the indexed 19,117 bytes. offline.log records selected disassembly
and direct branch references. The verifier decodes four bounded slices
inside that FDE, including the incoming jne at 0x29651f8 to 0x296532d.

* The 0x90 copy to rsp+0x210 gives +0x50 in RBX and +0x68 via RAX
  to rsp+0x758. R12D receives zero-extended +0x70. The unsigned
  (status-1) comparison at 0x29653fd routes outside 1–4 to 0x2965718.
  Status 54 exits to 0x2966c07. The other paths converge at 0x2965483
  through the optional stack push or a direct skip.
* The unsigned bound and BT on 0x3f001e admit 1–4 and 16–21. Other
  continuing bytes go to 0x2965566 for the single +0x190 store.
  For members, adding parent +0x188 to RBX branches on carry to
  0x2966deb before the first accounting store at 0x29654a9.
* Zero copy length jumps to 0x2965504. The successful copy path reloads
  R9 at 0x29654ff. Members >=5 join 0x2965566. Below 5, both reserve
  stores precede the add of parent +0x1a0 to the saved +0x68 word.
  JO to 0x2966ddf skips the refund store and prepares a separate argument
  before joining 0x2966deb. Both overflow paths reach the indirect call
  at 0x2966df0. Normal paths converge at 0x2965593.

## Interpretation and limits

Gas and refund are inferred names for unsigned and signed checked sums.
Exit values describe register-control edges and visible frame words at
the branch. Valid disjoint memory, a selected remaining frame and normal
intervening helper returns are premises. No claim about actual status
reachability, unwinding, later rollback, the other result arm, full EVM
integration or compiler identity. No registerable whole-body candidate or
gate change. No captured execution.

## Evidence

Change types: non-ui

Test results: Run at the submitted commit on Linux AMD64 with Capstone
5.0.7, pyelftools 0.32 and Rust 1.95.0. Seven tests pass per profile.

Proof of change: The optimized probe uses the real crate. Python extracts
gate immediates from checked instructions and uses 65-bit carry and sign-bit
overflow formulas. It compares exits and all four final words for 256 bytes,
three gas inputs and five refund pairs at fixed reserve inputs.
All 3,840 rows agree. In-memory mutations swap JB and JO separately and
redirect the refund store to +0x198. Each fails the instruction check
independently of the file hash.

Runtime logs: offline.log contains the static comparison and negative controls.
Replay from the repository root with the authenticated artifact installed.

```sh
p=research/work-items/RE-011-node115-part-evm-06-proof
s=src/node115-child-reserve-fold
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/ev6-target"
make doctor
make verify
cargo +1.95.0 test --locked --offline --manifest-path "$s/Cargo.toml" -q
cargo +1.95.0 test --locked --offline --release --manifest-path "$s/Cargo.toml" -q
cargo +1.95.0 clippy --locked --offline --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
python3 "$p/verify.py" >work/ev6-replay
diff -u "$p/offline.log" work/ev6-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
