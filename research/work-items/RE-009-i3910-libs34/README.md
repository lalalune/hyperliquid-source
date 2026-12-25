# RE-009 #3910 · Four shared Storage helpers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. No capture, probe or node executable ran. Rust source is MIT.
Existing models and dependencies retain their own terms.

## Result

| Function | Owner within Foundation | Prior raw | Prior 4-byte fields | Generated fields | Final raw |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x230e6e0` BlockAndReceipts cleanup | rust-core | 486 | 20 | 20 | 555/555 |
| `0x3ef37d0` EthereumTxEnvelope encode_2718 | vendored-crates | 234 | 6 | 6 | 254/254 |
| `0x4e342b0` serde missing evm_db | vendored-crates | 93 | 3 | 3 | 104/104 |
| `0x5c15220` Debug for &ObjectIdentifier | rust-core | 53 | 2 | 3 | 61/61 |
| Total | | 866 | 31 | 32 | 974/974 |

The old unmasked region agreed on 850/850 bytes. The new result adds 108 raw
equal bytes, with zero masks and zero new function extents. It re-creates the
already placed fmt::write operand too. The four FDEs (280 bytes), four index
entries (32) and padded exception table (76) also match byte for byte. These
and all other supporting data receive no separate credit.

`prior.json` keeps the full rows from
`179a52a43aab2940dcc59a4d27a533f2aab40afc`, also found unchanged on
`dc45f34e41dcb6edb3c50aab4740fd111aa7d7a7`. The replacement generator nests
each of them in `prior_candidate` with the earlier history intact.

## How placement works

`capture.py` reads independently compiled relocatable objects and their
linked probes, without opening the node or earlier comparisons. It checks
function sizes, offset masks, link targets, compiler CFI and LSDA. The
archive model uses RE-011-evm-archive-row-drop-230e6e0 with the same harness,
transactions source, cold inliner limit and eight codegen units. The library
probe uses the RE-011-evm-state-rmp-3197450 EvmDb model, Alloy 2.1.1,
rmp-serde 1.3.0, serde 1.0.228 and const-oid 0.9.6. Both use Rust 1.95.0 and
ThinLTO. Two offline builds yielded the same `compiler.json`.

`verify.py` authenticates the node, replaces all four code and FDE ranges,
their four .eh_frame_hdr entries and the entire padded LSDA with a filler,
removes the four decoded FDEs and clears the frame cache. It repeats this
with a different filler. `predict.py` receives only that redacted view,
the probe records and the 40 disjoint source excerpts with their masks.
Only after the two predictions agree does verification read prior candidates
and compare against the original ranges. For each rel32 field the formula is
destination + addend − field VA, where the ELF addend is −4. `disassembly.tsv`
decodes the placed Rust output and checks each instruction's resolved operand.
`records.json` retains the full mask counts, typed destinations, alias search
results, CFI bytes, exception records and 33 checked RELATIVE entries.

* **Row cleanup.** Both arms of the unique 323-byte Poll model at `0x2de8f90`
  call the same 555-byte row symbol. They also identify the sdallocx and
  panic slots and the _Unwind_Resume PLT entry. The disjoint block builder
  at `0x232dff0` selects the body and system-entry wrapper. The fee-history
  receipt copier at `0x234ae90` selects the receipt vector. Both paths
  converge on `0x2310540`. The registered nested tree iterator and pair
  slice match the corresponding probe shapes and share their children.
  Fourteen FDEs fit the freshly compiled outer map destructor. Seven use
  the right nested helpers. Only `0x2306750` has no other surviving E8/E9,
  RIP LEA or RELATIVE references. It is also the sole match for its
  independently registered partially placed source. The reference scan
  includes possible byte-pattern false positives and does not exclude every
  form of indirect use. Removing the last unique candidate invalidates
  placement in the mutation test.
* **Envelope.** The registered trie caller at `0x43140f0` identifies the
  encoder and the BufMut dispatch slot. The five object PC32 addends select
  one aligned switch at `0x7bec18` across .rodata. The TxLegacy, TxEip7702,
  TxEip1559, TxEip4844 and TxEip2930 roles come from compiler symbols.
  Each route verifies a separate pair of length and field encoder GOT
  calls inside the registered linked Rust helper.
* **Missing field.** Of two like-shaped visitors, `0x4aeb2f0` alone calls
  this helper from its missing evm_db arm. The nearby inlined block_hashes
  arm and two additional references select the same string formatter and
  Error::custom among 44 and six compiler-shape candidates respectively.
  The compiler's 20-byte missing-field template occurs once in .rodata.
  Keeping a second error format reproduces the 104-byte EvmDb wrapper
  including the success arm. Removing that format reduces it to 97 bytes
  and eliminates the template operand. The reduced build retains fields
  at +28 and +48, as measured in `control.log`.
* **ObjectIdentifier.** The old alternate-lowercase label was inferred
  from a common formatting body. Fourteen other FDEs still fit the
  three-field compiler mask. The RELATIVE method pointer at `0x64c0c38`
  has one matching eight-vtable neighborhood at `0x6409038`, excluding
  the hidden central method from the shape test. All seven adjacent
  method pairs decode completely and agree over 3,431 bytes outside
  106 external rel32 fields. Their center at `0x16a1b60` binds the unique
  22-byte ObjectIdentifier format, the Display shim at `0x167b550`, and
  fmt::write. The fresh shim calls const-oid's ObjectIdentifier Display.
  Its node counterpart reaches `0x167b740` via GOT.

For each FDE, the compiler CIE and its personality select a CIE group.
The prior visible record and following record bound the missing FDE.
The retained starts and four function addresses give the sorted index
positions. The row's previous LSDA ends at the computed table start after
four-byte alignment, and the next table starts 76 bytes later. The compiler
table has 12 call sites, 73 parsed bytes and three bytes of padding.

## Reproduce

Use a Linux x86-64 checkout with the pinned artifact, Python 3.12,
Capstone 5.0.7, Rust 1.95.0 and cached locked Cargo dependencies. From the
repository root run

```sh
p=research/work-items/RE-009-i3910-libs34
sha256sum -c "$p/INPUTS.sha256"
s=$(mktemp -d)
nice -n17 bash "$p/build.sh" "$s"
nice -n17 bash "$p/control.sh" "$s"
nice -n17 python3 -B "$p/verify.py" --registry
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier also works without rebuilding, using `compiler.json`.
`--registry` exercises the four proposed replacement rows in isolated
temporary storage. `--write --proposal PATH` regenerates local products
and saves the proposed rows without editing any registry. `build.log`
and `control.log` replace the private build root with `<scratch>`.
`offline.log` records the replay and isolated registry totals. Controls
reject one flipped bit at each of 974 code, 388 unwind and 792 relocation
bytes, four shifted starts, four truncations and ten changed witnesses.

## Limits

This is operand placement at known addresses with independent disjoint
witnesses. The 555-byte reconstruction uses a layout model. In that probe
the BlockBody, receipt-vector and Entries children are 451, 252 and 221
bytes versus 125, 192 and 173 in the node. Three typed Alloy tails are 494
bytes versus 503 and the 4844 tail is 505 versus 516. Their existing Rust
witnesses and cross-references support the bindings. They remain distinct
codegen gaps in these probes. The original private type declarations,
whole-program link order, runtime storage behavior and full ELF equivalence
remain open. No component milestone or acceptance gate changes.
