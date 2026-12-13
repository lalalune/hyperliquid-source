# RE-012 — Which decoder owns a received gossip EVM key and value?

Component `node-runtime` on Linux x86-64 node #115. Reference
`artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worktree base `043140db1f03cf49f10d462436a5f385ad28abb3`. Addresses are
hexadecimal ELF virtual addresses with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: The [receiver](../RE-012-node115-gossip-evm-receive/)
uses a 32-byte charge per row. [This independent rebuild](read.rs) resolves
the two owned slices and their failure cleanup in the complete element FDE.
[records.json](records.json) retains both inputs to the comparison, the
negative build, exact FDE hashes and offsets, call operands and disassembly.
[rebuilt.hex](rebuilt.hex) contains the single compiler-produced FUNC added
to the byte registry. The two census expectations include this function.

Test results: Two identical pairs of compiler objects, a failing layout
control, all 457 mutation checks, the prior page and receive comparisons,
24 focused Python tests, catalogue checks and inventory reproduction passed.
The repository-wide suite has separate failures in digest and checkout
assumptions. No milestone change is requested.

Runtime logs: [validation.txt](validation.txt) records only offline tools
and rebuilt binaries. No reference executable, keys or peers were used.

## Observations

The startup reader loads `EvmKvsMsg` at 2ad93a3 and calls 26ff830 at
2ad9527. Three paths load the element reader into RDX at 26ffa1b,
26ffb08 and 26ffde3 and call 232c140 at 26ffa2c, 26ffb19 and 26ffdf4.
These account for all matching RIP-relative LEA RDX and E8 displacements
to the respective targets in .text. Other address forms remain possible.
232c14e saves RDX in R14, invoked at 232c270. This use grounds the runtime
attribution without inferring original crate ownership.

Inside 2cd7660..2cd7829 each field loads the same byte callback 2cd7960
and invokes 232bd60. Tag 12 hex selects a buffer. The capacity and length
test can bypass shrinking. The other paths reallocate a nonempty allocation,
release an empty one or handle allocation failure. The second error path
releases the first slice. Success stores four words starting at output +8.
The landing pads include conditional releases and unwind resumption.
This supports a pair of boxed byte slices. The public receiver retains
its existing ByteVec API.

## Comparison and limits

[build.sh](build.sh) separates [bulk reads](bytes.rs) from the caller to
retain the callback operand. It verifies the SHA-256 of the primitive
source in the RE-005 cross-CGU experiment and uses the RE-012 error
ownership experiment's locked jemallocator dependency. Both PIE rlibs use
one codegen unit and optimization level 3. The driver uses ThinLTO and
saves intermediate objects. [main.rs](main.rs) checks both fields, five
lengths through 65,536, truncated fields, exact/short budgets and trailing
input. Its tightly allocated inputs do not exercise spare capacity.

* 405/457 raw bytes agree. All 401 bytes outside the 14 four-byte RELA
  fields agree. [verify.py](verify.py) checks addends, symbols, instruction
  operands and destinations independently. Changes in all 401 fixed bytes
  break comparison and changes in all 56 masked bytes break a binding.
* Two PC32 fields address the byte reader, two PLT32 fields call the
  vector helper and nine GOTPCREL fields reference resize, allocation
  failure or sized free. Relative entries 64df588, 64df498 and 64df4a0
  lead to 635a7a0, 141e264 and 635de30. The remaining PLT32 operand goes
  to 63f0a50 through jump slot 64ee178 for `_Unwind_Resume`.
* Relying solely on `into_boxed_slice` preserves size and bindings but
  changes the two capacity comparisons at decimal offsets 63–64 and
  228–229. The explicit shrink guard restores agreement. This does not
  uniquely identify the original Rust expression.
* The 89-byte scalar reader matches raw and already has a serialization
  entry. The byte-vector helper is 249 vs 295 bytes and the outer reader
  636 vs 635. Neither receives credit. The allocator bodies, exception
  metadata, data placement and integrated runtime identity remain open.

## Reproduce

Use Bash at repository root with cached offline Cargo sources, rustc
1.95.0, binutils and Python with Capstone. The log uses the same locked
allocator output already built in the page experiment. Omitting DEPS_DIR
builds it in the output directory. The verifier disassembles all nine
listed FDEs and retains 424 selected instructions.

```bash
d=work/runtime-gossip-115
p=research/work-items/RE-012-node115-gossip-evm-pair
bash "$p/build.sh" "$d/evm-pair"
python3 -B "$p/verify.py" "$d/evm-pair"
(cd "$p" && sha256sum -c MANIFEST.sha256)
for t in first_party_byte_census_115 node115_catalogue node_runtime_115 node_runtime_closure_115; do
    python3 -B -m unittest discover -s tests -p "test_$t.py" -v
done
make catalogue-check reproduce
```

Next question: how does the startup receiver finalize the checkpoint on
Done and clean up after a rejected page?
