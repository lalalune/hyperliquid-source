# RE-005 #3929 · Which 96-byte vote map does the QC reader call?

Component serialization, Linux x86-64 node #115. The only target is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference base 32eda42c3e with the grouped-record and inline-vote packets
in this change. Static comparison only. No gate requested.

## Evidence

The seven calls in the reconstructed [QC caller](../RE-005-node115-serialization-grouped-records/)
at ELF VA 0x5968d20 qualify again in this build. Its final call at
0x5968e97 names the compiled Votes decoder and reaches 0x4de6470.
The complete FDE ends at 0x4de6635 exclusive, before INT3 padding.
The following are observations from that FDE and [records.json](records.json).

* 0x4de647d loads the row callback 0x5820e50 into rdx. 0x4de6489
  calls 0x5825e60. At 0x4de6493 a result byte other than 0x12
  diverts to the error copy and returns tag 1.
* Fewer than two rows bypass sorting. Lengths 2 through 20 use
  0x53e6aa0 and 21 or more use slot 0x64e88d8 resolving to 0x4f39140.
  Both paths rejoin before the call at 0x4de64da to 0x5b2d7c0.
* The post-dedup length comparison at 0x4de64ee includes 64 on the
  deque branch calling 0x5801ca0 with zero in esi. Above 64 the
  end pointer uses a 96-byte stride and the call goes to 0x515d480.
  That branch writes a high-bit-only tag. The normal result tag is 0.
* Cleanup calls slot 0x64df4a0 (RELATIVE to 0x635de30) with a
  96-times-capacity size. The PLT jump at 0x63f0a50 resolves via
  JUMP_SLOT 0x64ee178 to dynamic symbol 6, _Unwind_Resume.
  No vtable call occurs in this decoder.

## Implementation and comparison

[host.rs](host.rs) instantiates the independent [QC implementation](../RE-005-node115-serialization-qc-inline-votes/qc.rs)
with the Votes trait method outlined. The inferred operations are stable
sorting by address, replacing equal keys with the later vote, then
constructing a compact deque or BTreeMap. The names are inferred.
The original private-call build produced 450 bytes and omitted the
return-pointer move into rax. Retaining the decoder address in the
comparison host restores this instruction. No object bytes are changed.

One new FDE, 423/453 raw equal, 417/417 equal outside nine four-byte
ELF RELAs with addend -4. The verifier checks one PC32, six PLT32 and
two GOTPCREL fields against opcodes, symbols and signed destinations.
The 453-byte unlinked section starts [bodies.bin](bodies.bin). The
following 499-byte dedup section agrees raw with both 0x5b2d7c0 and
0x2318520 and receives no new credit. Both header/FDE pairs, the
two CFA programs (34 bytes), zR and zPLR CIEs under the existing
personality-pointer rule, and 26 LSDA bytes pass the unwind replay.

Two other 453-byte FDEs qualify under the instruction mask. At 0x2dd25f0
and 0x4de6040 the row, vector, tree and long-sort fields all select
different destinations. Their resolved edges are retained as negative
controls. Neither gets credit. The existing [partial validator comparison](../RE-005-node115-serialization-l1map-validator-decode/)
is unaffected.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone 5
and rustc 1.95.0. The script uses the grouped fork rlib, QC support rlib
and Wave 5 allocator shim. No Cargo resolution or executable link.
Opt-level 3, overflow checks, v0 symbols, edition 2021 except the 2024
shim (one CGU), PIE object with 16 CGUs. [Offline log](offline.log)
includes two identical builds, the private-call control and rejection of
changes to the first and last bytes and all nine displacement fields.

~~~sh
p=research/work-items/RE-005-node115-serialization-qc-outlined-votes
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 -Vv
python3 --version
python3 -B "$p/rebuild.py" --controls
python3 -B -m unittest -v tests.test_serialization_qc_outlined_votes_115
objdump -d -Mintel --start-address=0x4de6470 --stop-address=0x4de6640 artifacts/node/115/hl-node
~~~

Use --write --controls to regenerate local outputs and --register to
register the single decoder, then make catalogue. No helper beyond the
dedup body and caller is claimed identical in this build. Final placement,
the allocator, sort and tree implementations, the component denominator
and whole-ELF identity remain open. Next compare the distinct QC row
callback at 0x5820e50 and its signature reader at 0x542efe0.
