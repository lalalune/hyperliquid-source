# RE-002 #3929 ethers-core on node #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `fb902e17b6a05d0b0f6a9669987d044804705360`. Only this packet changes.

## Candidate and observations

The [wallet loader](../RE-012-node115-wallet-key-loader/README.md) left
`0x16a22e0..0x16a248a` opaque. This is one published-source candidate for
the coordinator, ethers-core 2.0.14 `utils::public_key_to_address`.
Raw equality is 378/426 positions, zero raw-equal bodies. One complete
FDE agrees after excluding exactly twelve decoded RIP-relative disp32
fields (six calls, six data LEAs). [Output](offline.txt) lists all
offsets and both destinations. No immediate, stack offset or branch
is masked. All 81 instructions are reachable in the static CFG treating
the two terminal panic calls at +0x175 and +0x1a4 as diverging.
The verifier decodes actual .eh_frame entries using the index as a locator.
Six RIP-indirect calls in five linearly decoded caller FDEs use RELATIVE
slot 0x64e1388. These corroborate the earlier wallet observations, without
claiming exhaustive references or reachability of every caller site.

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build facts](../RE-002-build-provenance/provenance-115.json) agree with
the single vendor marker at file offset 0x44f410. The path starts at
0x44f3f3. RELATIVE location 0x6408f68 supplies length 66 and 406:5.
The rebuilt location names the same file suffix and coordinates in
the 2.0.14 archive. That line asserts length 64. The adjoining invalid
tag branch has a separate sec1 location at point.rs 193:37.

## Interpretation and limits

RSI passes through to the point encoder with EDX zero. Tag 4 at
rsp+0x11f proceeds to update with 64 bytes starting one byte later.
The state constants 136 and 1, 32-byte finalize and loads at rsp+0x16c
and +0x17c from the copied digest at +0x160 implement the upstream
uncompressed encoding, Keccak-256 and last-20-byte extraction into the
RDI result. Tags 2, 3 and 5 route length 32 to the assertion, tag 0
routes zero and remaining invalid tags go to the unwrap error path.
These are compiled branches, not assertions about valid input reachability.

The call labels follow rebuilt symbols and slot bindings. Compare prior
[tiny-keccak](../RE-002-node115-p256-keccak-sha2-link/linked-comparison.json)
and [k256](../RE-002-node115-k256-link/README.md) results. In particular
sv1 k256 0.13.3 produces **400 vs 478 bytes** for the encoder at
0x2f33ed0. The separate 0.13.4 placement explains that window, without
establishing one common build. No helper body credit here. memcpy remains
dynamic. Panic helper identities and the sec1 Debug method are inferred,
with only the vtable header and method slot checked for the latter.
No original lock, exact flags, private edits elsewhere, unique version,
whole-crate identity or gate closure follows.

## Evidence

Change types: non-ui

Test results: Linux AMD64, rustc 1.95.0 (59807616e), Cargo 1.95.0,
Capstone 5.0.7 and pyelftools 0.32. Run from root with the FDE index
and cached pinned inputs. The comparison uses the existing sv1 manifest
and lock (both digests checked), ethers-core MIT OR Apache-2.0 archive
SHA-256 `82d80cc6ad30b14a48ab786523af33b37f28a8623fc06afd55324816ef18fb1f`.
For initial public input provisioning run the build.sh cargo command
without --offline. The driver only retains the upstream symbol. Neither
ELF is run.

```sh
set -eu
p=research/work-items/RE-002-node115-dep-vendored-crates-ethers-core-proof
bash "$p/build.sh"
python3 "$p/verify.py" >work/eth-replay.txt
diff -u "$p/offline.txt" work/eth-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: the previously opaque wallet callee now has a compiled
source comparison. Changing update length to 63 breaks retained equality.
Flipping the first call displacement passes normalization but fails slot
validation. Linked addresses in the log can depend on the build environment.

Runtime logs: [offline.txt](offline.txt) records the verifier command above,
including both controls. No runtime fixtures or captured execution.
