# RE-006 #3915 cancellation batch fold at 0x2704e50

Component `orderbook`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `c162a4ab1ecaa092dd566348d236dfde4fc0c585`.
Does one specialized Rust iterator reproduce the missing step from both
numeric and client-ID batch handlers into the compared single-order cancel?

## Evidence

ELF VAs, half-open ranges. The direct calls at `0x2c2c470+0x12b` and
`0x2c2f7d0+0x137` converge on the result collector at `0x231d1c0`.
Its call at +0xbc targets **0x2704e50..0x2705063**. The .eh_frame FDE
at 0x1133064 establishes the extent. The verifier checks incoming
instructions and reachability, all 120 instructions of the loop, both
normal and exceptional control flow, and the landing pad in the collector.

The empty range branches at +0x2a past the body. Each 32-byte row supplies
a dword and 24 bytes at +8. The latter go by reference with the dword,
user and flag into the +0x137 call to 0x2c6ad70. The two bytes loaded at
+0xf4 and +0xfa pass separately. The comparison against 0x1a2 at +0x144
skips copying the failure payload on success. Both paths write a 16-bit
tag, advance the initialized count and step 112 output bytes. The payload
of a success is unspecified. The loop traverses subsequent rows on error.

On unwind from the call, +0x1dd stores the count of **completed** rows
through the output length pointer, releases input storage if capacity is
nonzero, then resumes. On normal exit +0x1ac publishes the count and the
same capacity guard applies. The collector's pad at +0xe1 calls the shared
0x22fc7f0 vector destructor. This explains why an interrupted row must
not be included in the length. No rollback of exchange effects is inferred.

## Implementation and comparison

The field roles and Rust type names are inferences. [batch.rs](batch.rs)
uses the local MIT [cancel implementation](../RE-006-node115-orderbook-cancel-by-id-match/lib_jem.rs)
and its allocator ABI. The iterator closure propagates one error into
one result with Rust's question mark operator. Only its specialized
`IntoIter::fold` is claimed. The generic machinery and previous callee
are not separate credits. The enclosing probe, stand-in callees, error
variants, and tag interpretation outside this specialization remain open.

One complete FDE. Unlinked 516/531 equal bytes. After
placement 1/1 raw equal, 0 normalized-only, 0 unmatched within this
selection. [windows.json](windows.json) retains the original object
body and each relocation, [bodies.bin](bodies.bin) the placed object.
S+A-P, signed little-endian rel32, addend -4 throughout. PLT32 +0x138
uses the registered cancellation destination selected by the Rust call.
GOTPCREL +0x1c7 and +0x207 use the unique RELATIVE slot for the registered
sized deallocator. PLT32 +0x20f uses the dynamic _Unwind_Resume PLT stub.
No instruction masks. No other RIP data references or vtable accesses
were found in this loop.

The CFI program, FDE range and augmentation size, CIE encoding and LSDA
bytes agree. FDE CIE-reference, PC and LSDA pointers and the CIE personality
pointer depend on layout and are excluded from the metadata byte comparison.
The target personality slot resolves to 0x5cad7b0. Its implementation and
the complete linked unwind layout remain unverified.

## Reproduce

From repository root on Linux x86-64 with Python 3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0. Standard library only, no Cargo graph.
Two clean temporary directories under work/ each use
`rustc +1.95.0 --edition=2021 -O -Clto=thin -Ccodegen-units=16 --emit=obj <absolute-path-to-batch.rs>`.
No captured or generated code is run. [offline.log](offline.log) records
the double build, boundary checks and body, relocation and LSDA corruptions.

```sh
p=research/work-items/RE-006-cancel-fold-2704e50
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `--write` to regenerate the two comparison files.
At b05d9547d5 the differing-callees shard already covers 0x2704e50.
This comparison checks that registration, independently binds the
calls and tests cleanup metadata. No additional bytes claimed.

## Remaining work

Exploratory outer builds gave 281 bytes for the 287-byte result collector
and 323/335 bytes for 331/343-byte numeric/client-ID handlers. These
extents are excluded. Next isolate the allocation overflow branch in
0x231d1c0. No credit for other copies or whole-component identity.
