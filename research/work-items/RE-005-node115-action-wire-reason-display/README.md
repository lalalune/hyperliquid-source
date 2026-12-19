# RE-005: the reason formatter of action-wire error messages, 0x46dd780

- Component: `action-wire` (issue 11390; found from the rust-core-p07 part list, which allocated it by address)
- Target: Linux x86-64 node 115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: partial. 1 complete function (47 bytes) is equal outside relocation fields, and both relocation
  fields (the two phrases in .rodata) resolve equal; not linked. The original type name is not known.
- Addresses are ELF VAs. Nothing captured or built is executed.

## Answer

0x46dd780 is `<&T as core::fmt::Display>::fmt` for a type holding a bool, compiled by rustc 1.95.0 from

```rust
if self.0 { write!(f, "during extreme L1 congestion") } else { write!(f, "immediately after network upgrade") }
```

(probe/src/main.rs; the type name `Cause` and the two callers are ours). The node takes its address twice in the
registered action-wire error Display 0x46ef710 (tools/refs.py, offline.log); the repo emulator
src/action-wire/src/error_display.rs already prints these phrases for formatter 0x46dd780, and its tests show them in
"Only post-only orders allowed ..." and "Withdrawals disabled ...".

## Observations

- `packet.py --check` (offline.log): every byte outside relocation fields is equal; both fields resolve equal (data);
  3 one-bit changes and 1 one-byte shift of the compiled body are rejected. No field was filled from the target.
- Negative controls (tools/negative.sh, offline.log): `f.write_str` in each branch, and one `f.write_str` of a selected
  string, both compile to 58 bytes and do not match. Inference: `write!` with a literal goes through `Formatter::write_fmt`, whose
  statically known string path loads the writer before the branch, as the target does.

## Limits

- The field is a bool in the stand-in; an enum with two fieldless variants and the same branch order is not excluded.
- No gate changes.

## Reproduce

```sh
P=research/work-items/RE-005-node115-action-wire-reason-display
$P/build.sh OUT && python3 -B $P/tools/packet.py $P --rebuild --objects OUT/objects
python3 -B $P/tools/packet.py $P --check
```
