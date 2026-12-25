# RE-002 #3929 · libc.so.6 and the #115 child cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f9da05f51bbdb6ffc24375b003743eac78660f8a`. Foundation, static offline only.
New MIT files comprise an independent Rust drop probe, verifier, raw replay log,
this report and relative manifest. No registry or gate edits.

## Question and prior evidence

Does the FourOptFiles twin at 0x15382f0 implement the same descriptor
cleanup as the two normal paths following the node's child wait, including
on unwind? The catalogue row `node115-fde-twin-15382f0` already qualifies
47 equal bytes and 16 relocation bytes. RE-001-i3906-foundation-relocations-wave3
lists this address as a witness. RE-012-process-wait-115 identifies the wait
callee and records the direct cleanup call. This replay adds the LSDA edge,
both inline comparisons and a real std Child link for that existing row.

RE-002-build-provenance/provenance-115.json lists libc.so.6 and GLIBC 2.39.
The ELF confirms one such DT_NEEDED and that maximum numeric version need
for this provider. The specific undefined dynsym 17 close needs GLIBC_2.2.5
through version index 3. RE-002-node115-vendor-inventory/inventory.json
tracks Rust source paths and supplies no libc.so.6 source or fork pin.
Neither the ABI minimum nor the Ubuntu build inference identifies the
loaded libc build, interposition, private behavior or exact source revision.

## Observations

The verifier reads the actual .eh_frame entries at the indexed addresses,
decodes both full instruction streams and checks immediate branch boundaries.
The caller FDE at 0x104e31c points to LSDA 0x178828. Its ULEB call-site
row [0x15362f0,0x1536319) covers wait at 0x15362fa and the second call at
0x1536314. Action zero selects cleanup at 0x1536538. The pad saves rax,
passes rsp+0x54 (also the wait input) to 0x15382f0 and rejoins 0x1536594.
On normal return both result branches instead inline four checks at
rsp+0x60/64/68/6c. All eight calls and the helper's three calls and final
tail jump resolve to close GLOB_DAT 0x64dfe78. Each skips -1 independently.
These are static sites, not twelve calls per wait.

The Rust object has four R_X86_64_GOTPCREL close -4 fields. GNU ld places
the section using the helper FDE start and its GOT using .rela.dyn alone.
No target operands are linker inputs. All 16 differing bytes disappear,
giving 63/63 equal without masks. Substituting close's distinct JUMP_SLOT
0x64ee1a8 leaves 12 differing bytes across all four fields. Changing the
actual LSDA landing offset by one in memory fails the cleanup assertion.

The agreement supports Child drop semantics at this call site. Identical
code for other layouts prevents unique source attribution. The caller,
unwind bytes and runtime provider are outside the compiled denominator.
Coordinator candidate for stronger evidence on the existing row only.
Zero additional window bytes or milestone claims.

## Replay from repository root

```sh
p=research/work-items/RE-002-node115-dep-dynamic-libc-so-6-proof
mkdir -p work
python3 "$p/verify.py" > work/libc-replay.txt && diff -u "$p/offline.txt" work/libc-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier invokes rustc +1.95.0 --crate-type=lib --emit=obj -O
--target x86_64-unknown-linux-gnu and ld -shared -T with temporary layouts.
Versions, raw hex and control results are in offline.txt. No captured code runs.
Base `make doctor` passed (analysis ready, exact rebuild unavailable).
Base `make verify` verified 39 imports then failed in verify_packets.py
with `Packet file digest mismatch: src/node115-agent-erase-state/nonce.rs`.
Isolated checks above cover only this packet. Live PR counts and overlap
checks remain with integration under the offline restriction.
