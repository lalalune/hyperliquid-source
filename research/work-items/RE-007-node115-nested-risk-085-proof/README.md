# RE-007 #3916 · Both destination guards calling margin on node #115

Linux x86-64 ELF VAs in `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and tested inputs at `35e1f98ed210f6f29a098700b47c42a10d8479a0`.
The new MIT verifier, offline log, this report and manifest are the only changes.
No new membership or gate. The coordinator can review two placement upgrades
for existing dex-registry windows at the risk interface.

| Registered guard | Unplaced equal bytes | RELA fields | Predicted equal bytes |
|---|---:|---:|---:|
| 0x2c03530..0x2c0379e | 526/622 | 24 | 622/622 |
| 0x54f3710..0x54f397e | 540/622 | 24 | 622/622 |

## Question and method

Can we predict both callers without reading either one's displacement fields
to decide placement? The earlier [lower](../RE-007-node115-dex-registry-limits/)
and [upper](../RE-007-i3920-dex-registry-upper-limits/) comparisons checked
bindings against observed destinations. The [whole guard proof](../RE-007-node115-whole-dex-registry-proof/)
uses injected need in tests. The [child placement](../RE-007-i3916-risk-rebuild-shortfall-operands/)
covers the 898-byte callee itself. Here the two callers are held out together.
The verifier recompiles the whole guard packet's MIT check.rs and deps.rs
with rustc 1.95.0 and checks equality with the lower packet's body.bin.
The object hex, complete RELA offset/type/addend/address/symbol list, witness
bytes, raw difference offsets and target hashes are in [offline.log](offline.log).

For each four-byte field compare the signed value with S + A − P, using the
GOT slot for type 9 and the unwind PLT entry for its type 4 call. P is the
guard VA plus the ELF field offset. Compare every remaining byte directly.
Zero masks, zero patched instructions. Two unplaced mismatches become two
complete predictions. Fourteen zero bytes in the upper fields already agree.
This is a static address assignment using recovered helper identities, not
a standalone link. Each caller decodes to 138 instructions with 17 checked
local jump destinations. The index locates actual pcrel FDE records, whose
CIE encodings, starts and lengths are checked in the authenticated ELF.

## Independent inputs and observations

* The sole RELATIVE pointing to 0x3bebd70 selects GOT 0x64e7a70.
  Unique reverse lookups also bind Once, unwrap and cleanup. A separate
  0x4479470 peer adds 0x60, calls 0x4716be0, and names the default cell,
  flag, Once table and Location. The initializer pointer independently
  selects 0x64fda80. The flag references use A=116 for cell+120.
* The drop and format FDE pair identifies a unique 112-byte, align-16
  error vtable. The source path plus 11:29 identifies the clearinghouses
  Location. Anonymous object sections are assigned by consumer role.
  The two conversion vectors are unique in .rodata. Repeated scalar and
  message data use disjoint references 0x1505c32 and 0x242317a and must
  match object contents. The dynamic jump slot names _Unwind_Resume.
* On the initialized lookup-miss path, +0xbf tests the null result and
  +0xc9 leaves the default in rdi. +0xcd supplies house+0x148 in rsi.
  The verifier tracks constructor 0x44e9f40 stores through the successful
  120-byte publication by 0x44db370. Offsets 0, 8, 24 and 72 hold 0, 8,
  0 and 0. Padding is left unknown. At 0x3bebd87 negating zero takes
  jno. Zero length takes 0x3bebdb3 to 0x3bebddd. All four flat iterator
  pointers equal 8, so both ranges compare empty. The code loads oracle
  metadata but consumes no mark. At 0x3bebfca xor clears eax, jne falls
  through and the epilogue receives r14=0 from +0x48. It returns zero.
  The log records this manually selected path and checks its branch
  destinations. The verifier does not emulate instructions or derive flags.

## Inference and limits

For this miss, once the active guard reaches the fold, the extended limit
cannot rescue an above-base wrapping total. +0xe0 accepts through the base
inclusive. Otherwise the zero result selects 0x175 at +0x140 before the
extended comparison. This connects the initialized row to both actual calls
without assuming that a synthetic all-zero Rust user has valid layout.

The child at src/node115-risk-initial-shortfall/margin uses rows for positions
and book for position types and event stand-ins. Its UserState prefix and
Oracle metadata explain the reads. The production target is the captured
ELF. The rebuilt caller is a probe with lookup, default, error and shortfall
adapters. Its third register does not establish a third Rust argument.
The child tests are separate. No linked caller-to-child Rust identity,
helper body equivalence, Once synchronization proof, request reachability,
runtime result or whole-node claim. Next resolve the submit tag producers.

## Offline replay from the repository root

```sh
make doctor >work/n85doc 2>&1
make verify >work/n85verify2 2>&1
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-risk-initial-shortfall/margin/Cargo.toml --target-dir work/n85cargo
p=research/work-items/RE-007-node115-nested-risk-085-proof
python3 "$p/verify.py" >work/n85replay
diff -u "$p/offline.log" work/n85replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor returned zero with exact rebuild readiness false. The first verify
timed out during packet validation. Retry passed on the base with 16,181
manifests and 14 grandfathered rows. Four child tests passed. Each caller
rejects 622 independent single-byte flips and an incorrect shortfall GOT
assignment. Changing the actual constructor balance immediate to 1 in an
in-memory negative fixture fails the row check. No captured code ran.
