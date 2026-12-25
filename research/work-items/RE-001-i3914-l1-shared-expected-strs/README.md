# RE-001 #3914: 42 serde invalid-length &str constants of l1-shared readers as data windows

- Component: `l1-shared` (issue 3914). Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: 42 16-byte `&str` objects in `.data.rel.ro` hold a serde length message for one of 9 l1-shared types
  (MultiSigSigners 6, Context 5, UserAndNonce 5, MainAgent 5, ExtraAgent 5, MultiSigTracker 5, AgentTracker 5,
  RawSignatureTracker 3, Hyperliquidity 3) and are referenced only by functions that are registered `l1-shared` code windows without a
  dependency tag (123 functions; 15 objects have one referencing function, 24 two, 3 twenty). A rustc 1.95.0 probe
  emits one 16-byte constant for each of the 9 distinct texts, and all 42 #115 objects are raw-equal to the probe
  constant with the same text. They are registered as 42 data windows (672 B, 42 relocation words) in
  `research/data-windows/fp-l1-shared-expected-strs.json`. No code window and no gate changes.
- Rescan 2026-12-23: 5 objects added (Hyperliquidity x3, AgentTracker x2) after their readers were registered as
  l1-shared windows on main; the other 37 are unchanged.

## What these objects are

The `visit_seq` of a derived `Deserialize` calls `Error::invalid_length(i, &"struct T with N elements")`; the
second argument is a `&dyn Expected` whose data pointer addresses a promoted `&str`: a pointer to the text and its
length. Observation: each of the 42 is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend is
the text in `.rodata`, then the length; no other dynamic relocation falls inside it. The probe
(`probe-src/src/lib.rs`) returns `&"text"` from one function per text; rustc emits each constant as its own
16-byte `.data.rel.ro` input section with one `R_X86_64_64` to the text.

## Owner rule, and what it does not show

- The owner is read from the registry, not from the text: `strs.py --scan` takes every `&str` object of `.data.rel.ro`
  that some function refers to (the reference graph of RE-001-node115-fde-component-ownership), keeps those whose
  text matches `struct|tuple struct|struct variant|tuple variant <T> with <N> element(s)`, and keeps only those whose
  referencing functions are all registered `l1-shared` code windows with no dependency tag (`functions` and
  `function_windows` in `target.json`). Objects with any referencing function that is unregistered, tagged as a
  dependency or registered to another component are left out; for example the RawSignatureTracker objects whose
  readers are not all registered yet.
- The type names come from the texts; all 9 are l1-shared types in RE-001-node115-function-owners/type-owners.tsv.
  If the referencing windows move to another component, these windows should move with them.
- Limit: the texts and their addresses were read from #115 and the relocation addends are #115 `.rela.dyn` values.
  Equality confirms the object layout (pointer word, length) and the text; the texts sit in merged `.rodata` and
  are not registered here.
- Method and script are adapted from [RE-006-i3915-orderbook-expected-strs](../RE-006-i3915-orderbook-expected-strs/README.md)
  (component and probe crate name changed; dependency-tagged windows excluded).

## Reproduce

```sh
P=research/work-items/RE-001-i3914-l1-shared-expected-strs
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/strs.py --verify
python3 tools/run_tests.py --only tests/test_l1_shared_expected_strs_115.py
```

`--scan` rewrites `target.json` from the live registry, `--build DIR` and `--objects DIR` rebuild the probe
(rustc 1.95.0), `--register` writes the shard. `offline.log` holds the output of every step.
