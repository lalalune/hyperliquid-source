# RE-010 and RE-005 signer entry paths

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The question is whether the direct, multisig child and multisig envelope
entry points at `0x36aadf0`, `0x421bb70` and `0x3d38530` agree with an
independent Rust digest and public recovery implementation. The synthetic
vectors cover noop, twapCancel and updateIsolatedMargin. They include
invalid signature components, parity variants, optional expiry and vault
fields. The table records the synthetic inputs, all three digests and
recovery outcomes. No private signing material is required.

From the repository root run

```sh
d=research/work-items/RE-010-node115-action-signer-entry
CARGO_BUILD_JOBS=2 bash "$d/build.sh"
python3 -B "$d/entries.py"
```

The script compares two separately linked Rust drivers, checks the ELF
digest and FDEs, and follows the selected instructions in the offline
signing and curve interpreters. It reuses the sibling public recovery and
RMP signable packets, including their helper substitutions. See
[entries.log](entries.log) and [entries.tsv](entries.tsv) for 98 triples
with 153 recovered addresses and 141 expected failures, 18 additional
instruction-mode digest comparisons, three injected struct failures and
three chain/nonce probes. These results leave other variants, unobserved
failure paths, original ABI and full signer identity open.
