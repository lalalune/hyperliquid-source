# RE-008 #3926 · External transaction worker destruction at 0x5a3ad30

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline c5ea6f6edc. Can the same Rust future account for the
destructor in the forwarding vtable, the recorded channel drops and their
unwind paths? The poll implementation remains a partial result.

## Evidence

The worker reported in RE-001-node115-external-transaction-forwarding has
a pointer at ELF VA 0x64b8f38. In the preceding 24 bytes the RELATIVE at
0x64b8f20 resolves to 0x5a3ad30 and the next words are 152 and 8.
The field at +24 resolves to 0x5a7dce0. At 0x5a7dd6a and 0x5a7e051 the
poll body addresses Location records for node/src/consensus/server.rs
193:58 and 200:34. This establishes the allocation to consensus via the
paired callbacks. The checker follows the compiled constructor's PC32
reference to the corresponding table, checks size and alignment and
selects the two symbols through the absolute relocations.

The destructor occupies the complete FDE [0x5a3ad30,0x5a3ae4c). At
+7 it loads the byte at future offset 0x94. State 0 branches to +73,
state 3 falls through to +23, and the other states go to the return
at +140. Each live path drops the receiver at offset zero, decrements
the reference at +8, then the one at +32 and finishes with the sender at
+40. The two receiver call sites have different landing pads (+158 and
+215). The counter slow path has no landing pad. The calls through
0x64e72c0 do, at +148 and +153. Both object and linked CIE, personality,
CFA, LSDA, range and type entries agree with #115 using unwind_compare_115.

## Implementation and comparison

The model interprets states 0 and 3 as an initial and a pending async
block. It uses an unbounded counted receiver of shared buffers and a
counted sender of tasks. The captured 20-byte origin, Arc clone,
remote-before-local order and closed-channel bookkeeping come from the
poll body. Only the lock offset and potential for unwinding are modeled
for the network object. Encoding and lock operations are opaque call
boundaries. Extra users retain the relevant drop glue. The MIT message
types, counted sender and sized allocator are reused from
RE-008-node115-consensus-identity-batch-20/source. No target code is
linked or executed.

| ELF VA | Selected role | Bytes | Raw equal | Equal outside RELA |
| --- | --- | ---: | ---: | ---: |
| 0x5a3ad30 | Future drop | 284 | 239 | 224/224 |
| 0x5a555c0 | Inbox drop | 84 | 73 | 68/68 |
| 0x5a56e20 | Sender drop | 222 | 202 | 194/194 |
| 0x5a5cf00 | Plain receiver drop | 351 | 321 | 311/311 |
| 0x5a8c0f0 | Counter slow drop | 30 | 27 | 26/26 |

Only the first row adds coverage. One selected FDE qualifies, zero are
raw identical. The remaining four check consistency with the same build.
Each comparison places all four-byte PLT32 and GOTPCREL fields at the
recorded #115 destinations with addend -4. The checker verifies the
ordered symbol roles, consistent symbol bindings, target operands,
RELATIVE slots and the unwind PLT import. No other bytes are masked.
The registered body is the unlinked Rust object section. See census.json
and offline.log for offsets, hashes, raw differences and unwind records.

All five comparisons reject a bit flip at each byte position through the
unmasked comparison or a destination check, and reject either one byte
short or long. Adding one word to the inbox changes the vtable size
to 160 and leaves the drop extent unchanged but fails at twelve unmasked
positions, starting at +10.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2, GNU ld 2.42,
Python 3.12.3. From the repository root with two fresh output paths
run the following offline commands. The script checks the net-utils
lockfile, builds its channels dependencies with unwinding enabled and
uses Tokio 1.53.1. Rust flags include opt-level 3, overflow checks,
four worker codegen units and ThinLTO with inline threshold 225.
The linker permits unresolved allocator symbols for static inspection.
Do not run the generated executables.

```sh
set -e
p=research/work-items/RE-008-i3926-forward-drop-5a3ad30
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    out=work/forward-drop-$n
    bash "$p/build.sh" "$out"
    python3 -B "$p/census.py" "$out" > "$out/result.log"
    cmp "$p/offline.log" "$out/result.log"
done
objdump -d -Mintel --start-address=0x5a3ad30 --stop-address=0x5a3ae4c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a7dce0 --stop-address=0x5a7e357 artifacts/node/115/hl-node
python3 -B -m unittest tests.test_node115_external_transaction_forwarding
```

## Results and limitations

Both clean builds reproduce the log. The paired poll is 1663 versus
1655 bytes. The network slow drop at 0x5a8c530 is 417 versus 819.
These receive no credit. Private field types, the full network layout,
transitive callees, data placement and component identity remain open.
Next trace why the encoder result stays in registers across allocation
instead of being copied with the two reference counts as at 0x5a7dfb9.
No gate change.
