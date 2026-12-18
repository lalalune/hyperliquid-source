# RE-009 #3923 · ABCI LtHash storage replacement at 0x3c287d0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `98d620e7ae`. Can the [previous update mismatch](../RE-009-i3923-abci-lthash-erase/README.md)
be resolved with the same read, encoding, expansion and store boundaries?

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7. Static analysis and compilation only.
The verifier imports the previous MIT packet's allocator, caller list,
relocation and unwind readers. In scratch it appends [count.rs](count.rs)
to the hash-pinned [probe](../RE-009-i3923-abci-lthash-erase/probe.rs)
and replaces the single byte-count addition with a call to
`updated_bytes(self.bytes, v.len() as u64)`. It builds two independent
objects, then builds the unchanged probe as a negative control.

```sh
u=research/work-items/RE-009-i3923-abci-lthash-update
python3 -B "$u/update.py" >work/lt-update.log
diff -u "$u/offline.log" work/lt-update.log
(cd "$u" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_lthash_homomorphic_and_hardfork_115
objdump -d -Mintel --start-address=0x3c287d0 --stop-address=0x3c28a81 artifacts/node/115/hl-node
```

Initial recording added `--register`. [offline.log](offline.log) includes
the exact compiler invocation. [records.json](records.json) pins the
expanded Rust source, object, raw [body.bin](body.bin), FDEs, operands
and comparison. Use `--measure` for the comparison without registration.

## Observations

* ELF VAs. The .text FDE 0x3c287d0..0x3c28a81 (end exclusive) is
  called at 0x38c3809, 0x434d706, 0x434d7d8 and 0x434d868. The read
  at 0x3c28829 reaches 0x3d48700. A changed existing slot and its
  replacement use the same entry writer 0x3c29370 and expansion
  0x36c6100. The loops subtract at 0x3c28935 and add at 0x3c28a02
  in 16-bit lanes. The store at 0x3c28a6b targets 0x3d49270.
* The increment at 0x3c2898d selects all ones on wrap. The addition
  at 0x3c2899b sets carry, and both 0x3c289a0 and 0x3c289ab select
  the sum on no carry. The intervening count store preserves flags.
  Consequently the byte count at +0x900 saturates. The second select
  is redundant. The Rust probe uses the sum returned by overflowing_add
  on success and saturating_add on overflow. Seven compile-time checks
  cover zero, exact maximum and carry cases. This source form is sufficient,
  and the original expression is unknown.
* Unchanged control gives 634/689 raw and shifts the second expansion
  field to +0x1eb from +0x1ef. There is no shared relocation mask.
  The revised complete STT_FUNC gives 668/689 raw and 661/661 after
  excluding six PLT32 and one GOTPCREL field, each four bytes with
  addend -4. Each target operand is checked separately. CIE bytes
  match. The FDE extent and CFI match excluding the framing length,
  CIE distance, initial PC and trailing zero padding. Neither has an LSDA.
* Truncation, extension and changes to the entry, either carry select
  or either packed operation fail comparison. Flipping each displacement
  passes the masked test and fails the destination check.

## Limits

One first-party ABCI window following the existing LtHash allocation.
The table, slot, key and error types remain ABI models. External helper
bodies, the indirect cleanup at 0x3c2896a, final relocation placement,
vtable contents and runtime state transitions remain open. No duplicate
credit for the three erase callers and no gate change. Next bind the
entry writer 0x3c29370 to both of its uses in a single build.
