# RE-002. Hyper same-extent comparisons after the upstream census

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [same-extent census](../RE-002-i3929-harness-same-extent-census/)
registered the 39 previously open [Body](../RE-002-node115-hashbrown-hyper-body-link/)
and [Extra](../RE-002-node115-hashbrown-hyper-extra-link/) cleanup methods.
The active registry therefore keeps all 39 original `node115-i3929-hse-`
IDs, their `vendored-crates` attribution and their complete earlier
candidates. The earlier reports use their original probe identifiers.
The [comparison](prior-comparisons.json) maps each ID to its corresponding
probe record. The two separately registered evm-rpc forwarder methods
retain their first-party attribution.

| Earlier cohort | FDEs | Original equal bytes | Equal after placing earlier fields | Equal after placing new compiler sections |
| --- | ---: | ---: | ---: | ---: |
| Body | 19 | 11,461 | 13,072 | 13,186 |
| Boxed Extra | 20 | 4,146 | 4,620 | 4,620 |

The [verifier](verify.py) uses the compiler sections in the census, their
original relocation descriptors, the independently reproduced compiler
outputs in both reports and the pinned binary. The 437 Body and 120
Extra fields have identical geometry. All earlier Body sections use the
alternative atomic release in the Body study. Each earlier section still
fails at offsets 244 through 249 after placement. Every Extra section
already agrees outside the relocation fields. The final comparisons check
each complete body and SHA-256 with no masks. No new address ranges or
first-party credit result from this comparison.

## Offline replay

Reproduce both compiler probes as described in their respective packets,
then run the comparison from the repository root.

```sh
p=research/work-items/RE-002-node115-hashbrown-hyper-upgrades
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

The original census is pinned to the files present at
`fd1e2a6addca5a1acb868becef0b89a0b034f4a5`. If the census changes, use
`--archive` with a directory containing those files under their original
repository paths. The [log](offline.log) records the offline comparison.
