# RE-012 #3921 · Result destruction on five info query paths

Component `info-api`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `73554a0fc5dfef8d45202e6e06b6f009c626c443` plus the
[query cleanup packet](../RE-012-info-query-cleanup-115/) for its static ELF reader.
Source and reader hashes are in [census.json](census.json). The independent
Rust probe uses the repository's batch-11 myinner ActionError stand-in.
The question is how the enclosing result drops distinguish an error,
an absent row set, and owned rows on the exception path.

## Observations

All coordinates are ELF VAs. The [query map](../RE-015-node115-info-api-query-map/query-map.json)
supplies the closure associations. Each closure has two direct calls to
the first FDE below, one to each peer. All 20 sites are checked in the
decoded closure FDEs. The first column of extents is the entire registration.
Two additional FDEs per row are verified as peers only.

| Query | Closure | Representative FDE | Peer starts | Row bytes |
|---|---|---|---|---:|
| frontendOpenOrders | 0x2a3d9c0 | 0x29e2370..0x29e2453 | 0x29e6b50, 0x29e9ec0 | 168 |
| subAccounts2 | 0x2a35de0 | 0x29e6120..0x29e61fe | 0x29e9310, 0x29eb7b0 | 272 |
| subAccounts | 0x2a4b590 | 0x29e5fb0..0x29e6024 | 0x29e91e0, 0x29eb6c0 | 344 |
| clearinghouseState | 0x2a46df0 | 0x29e3570..0x29e3600 | 0x29e7130, 0x29ea370 | 144 |
| openOrders | 0x2a4ac50 | 0x29e3600..0x29e368a | 0x29e71c0, 0x29ea400 | 88 |

Four families compare the leading u16 with 418. Other values tail-call
0x29ec3c0 with the original pointer. The clearinghouse result instead
tests a byte against zero and passes +16 to that same destructor for
nonzero tags. Both subaccount results skip vector destruction when the
capacity at +8 is the signed minimum. A zero capacity skips deallocation.
The openOrders loop releases a buffer at row +0 and clearinghouseState at +32.

The 168- and 272-byte loops call an element destructor at +0x40 in each
function. Their LSDA maps this to +0x96 and +0x91 respectively. The pads
walk remaining elements and conditionally deallocate before resuming.
A second failure goes to +0xdd or +0xd8 (action 1, GOT 0x64df4c0).
The 344-byte path delegates initialized-row cleanup to 0x2329000, also
observed in the [constructor analysis](../RE-012-i3921-info-api-ownership-subaccount-unwind/).
Its own pad is +0x51. The other two families have no LSDA.

## Comparison and limits

The five representatives agree at 757/847 positions before placing 25
compiler fields. Object bytes, all relocation offsets, symbols, addends,
destination VAs and differences are in the census. PLT32 calls/jumps
and GOTPCREL loads use destination − 4 − field VA. Helper assignments
are target-informed from disassembly, then held fixed across all three
copies. [bodies.bin](bodies.bin) holds the five placed compiler sections.
All five and the ten excluded peers agree byte for byte without masks.
The FDE instruction streams agree ignoring trailing zero padding. LSDA
headers through the end of the call-site rows agree. The verifier rejects
a one-byte boundary shift, each +1 destination change and one bit flipped
at every byte. Two clean builds reproduce the same records.

Result and Option are inferred. Owning row stand-ins select the observed
strides and unwind behavior. Their internals, the State tail size and
vtable types are unresolved. **Four helper extents fail** in this build.
The census records their compiler and node hashes. Compiler/target sizes
are 282/297 at 0x230af10, 282/181 at 0x230f6b0, 238/327 at 0x2329000
and 648/488 at 0x29ec3c0. None receives credit. These differences limit
the claim to enclosing drop glue. The probe does not establish producer
layout, helper bodies, allocator internals, full CIE/action data or
component identity. No gate change requested. Next isolate the shared
0x29ec3c0 error drop and test its lower-level payload niches.

## Replay

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, Rust
1.95.0 and the locked offline cache. From the repository root with
fresh build directories, only compile and read files. Neither executable
is run. [offline.log](offline.log) records both comparisons.

```sh
p=research/work-items/RE-012-info-result-unwind-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/r1 work/r2; do
  CARGO_TARGET_DIR="$PWD/$d" cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" -j 4 --locked --release --offline -- -C save-temps
  python3 -B "$p/census.py" "$d"
done
python3 -B -m unittest tests.test_register_census_delta tests.test_info_api_query_map_115
make verify catalogue-check
```
