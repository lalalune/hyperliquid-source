# RE-012 #3911 · Node #115 LZ4 output capacity diagnostics

Worker part-transport-01, transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `9ec5f780ecdb112366fdb99e1096568d990782c7` plus this change.
The replay records the exact tested library hash. All target reads are offline.

## Scope and gap

[The original decoder proof](../RE-012-lz4-decode-115/PROOF.md) projects
errors to categories. [The formatter comparison](../RE-012-i3911-lz4-error-and-limited-display/README.md)
identifies the display and wrapper functions. Neither gives callers of
`src/node115-lz4-decode/lib.rs` the two counts for a failing run.
The crate has one library unit and no external dependencies. Its extension
reader checks u32 accumulation, its decoder handles capacity and history,
and its unit and adversarial tests cover categories and logical bytes.
This change adds `decode_detailed` and displays the output failure, sharing
the parser with the original `decode`. All other failures keep their category.

## Static observations

The verifier authenticates the ELF, maps VAs through PT_LOAD, checks six
indexed .eh_frame records (PC-relative sdata4 as in the repository index),
partitions their instructions and checks intra-body direct jump destinations.
[offline.txt](offline.txt) includes the selected bytes and disassembly.

* The TCP call at 0x2b79ace uses RELATIVE slot 0x64e7790 to enter
  0x477f8c0. The prefix goes from r13d to the sink capacity at rsp+0x48
  and rbx. At 0x477fc00 the logical position rbp is saved at rsp+0x50.
* Literal input exhaustion at 0x477fc64 takes precedence. At 0x477fc79
  unsigned above takes the literal count r15 greater than rbx-rbp to
  0x478008a, which adds rbp to r15 and clears r14d on normal arithmetic.
* The literal append calls 0x477e5c0 and increments the sink length.
  For a match, 0x477fd41 reloads that length and 0x477fd49 adds the
  match count r14. At 0x477fd60 unsigned above branches before history
  rejection, copying this sum to r15 and clearing r14d at 0x478006a.
  rbx holds the reloaded capacity. With a u32 capacity and checked u32
  extension plus at most 19, these sums fit the 64-bit host.
* 0x47800ab stores (r14, r15, rbx). 0x47800c7 loads the display function
  via RELATIVE slot 0x64eaff0. The call at 0x47800de goes to 0x477e770
  with a stack-aligned argument record, taking the even-pointer format path.
  Tag zero at table 0x7dfbd4 selects 0x4753c23. This arm presents +16
  before +8 to the same decimal helper 0x4753b10. Its digit-pair table
  and both length-prefixed templates are checked directly in the ELF.

## Interpretation and tests

Thus `actual` is the announced capacity and `expected` includes all output
through the first failing run. For example, after A and four copies, two
more literals need 7 bytes even if the capacity is 6. Truncating that same
literal input by one byte changes the result to Literal. A match can fail
capacity even with invalid history. The probe checks both public APIs on
each vector. Expected numbers are hand derived from these branches and the
verifier assembles expected messages from the two ELF templates. Two freshly
compiled mutations substitute the isolated run length for the cumulative
count independently. The log lists which cases detect each mutation.

From the repository root run

```sh
p=research/work-items/RE-012-node115-part-transport-01-proof
make doctor
make verify
cargo +1.95.0 test -j2 --locked --offline --manifest-path src/node115-lz4-decode/Cargo.toml
python3 -B "$p/verify.py" > work/transport01-replay.txt
diff -u "$p/offline.txt" work/transport01-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The Rust probe builds with rustc 1.95.0, edition 2021, -O and overflow
checks enabled. The earlier repository verification retry timed out during
packet checking. The scoped comparison uses static instruction reasoning,
assuming ordinary allocation, sink, cleanup and formatting behavior.
No captured execution, native ABI, other diagnostic payloads, TCP lifecycle,
or compiler-byte identity is claimed. No new registrable interval or gate.

## Integration constraint

`make doctor` passed. The initial clean verification passed at
`edeceb922d94bc10eb052b6140adf0cb7c84fe3a`. The completed rerun with
this change passed artifact and import checks, then failed with
`verify_packets: Packet file digest mismatch: src/node115-lz4-decode/lib.rs`.
This is caused by this source edit. The original
`RE-012-lz4-decode-115/MANIFEST.sha256` pins the base library SHA-256
`32012718534de5b876ebd98005a0eeed201adf472f039a689f5fdc1a1c01ad1b`.
That packet is outside worker write scope. Integration must reconcile
the historical pin before landing. Scoped results were 3 unit and 4
adversarial tests passed, 14 probe cases passed, both mutants detected,
and an identical second offline log.
