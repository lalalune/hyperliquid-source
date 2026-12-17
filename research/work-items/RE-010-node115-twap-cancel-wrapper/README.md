# RE-010 · Central TwapCancel wrapper

Component `action-dispatch`, base `043140db1f03cf49f10d462436a5f385ad28abb3`.
Static Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

Can a direct call to the independent Rust wrapper reproduce the cleanup
sequence and result stores of central arm 35? The earlier [single order
comparison](../RE-010-node115-single-order-handlers/) reported an extra
three bytes for this wrapper. The verifier first reproduces those bytes
using the unchanged source and flags.

The table at linked VA 0x609f00 selects 0x2bdaa19. The call at 0x2bdaa2a
reaches the FDE from 0x2c0a610 to 0x2c0ab47 exclusive. The scalar selector
at 0x2785b80 precedes two admission checks. The second receives one in R8D.
The call at 0x2c0a825 resolves the market through 0x64e5b38 to 0x46aac00.
The unsigned ID check at 0x2c0a844 rejects values at or above
0x0ccc_cccc_cccc_cccc with 0x154. At 0x2c0a868 the original sender,
market and ID reach 0x2c2f020. The outer tag is five even when the inner
cancellation returns an error. Earlier failures instead use tag 15.
The shared cleanup at 0x2c0aa66 calls 0x2443a40 until the iterator ends.

`caller.patch` changes only how the probe's main function retains the wrapper.
Taking its address kept an extra return-pointer move in the old build.
Calling the function directly lets rustc drop that move. With both tail
duplication and tail merging sizes set to one the error branches share
the tag store at 0x2c0a980. This reproduces the target placement without
editing the wrapper, IR or emitted machine code. The compiler flags used
to build the captured node are unknown.

Two independent builds agree on the entire 1,335-byte function section,
symbol and relocations. 1,282 bytes agree before normalization and 1,279
of 1,279 agree outside 14 four-byte PC32, PLT32 or GOTPCREL fields.
`records.json` gives the field positions, symbols and resolved destinations.
A single bit flip in each byte fails either the comparison or the independent
operand check. No branch, register, alignment or stack offset is masked.
The direct and timed paths remain in the earlier packet. The external
resolver, cancellation effects, other helpers, referenced data and ELF
layout require separate comparisons. This probe uses opaque call boundaries.

## Replay

Use Python 3.14, Capstone 5.0.7, GNU patch and rustc 1.95.0.
`comparison.log` captures the offline comparison and `validation.log`
contains the test output with compiler warnings omitted.
The captured node and visor were never run.

```sh
e=research/work-items/RE-010-node115-twap-cancel-wrapper
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
python3 -B "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test single_order_handlers
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml --test single_order_handlers
python3 -B -m unittest -v tests.test_action_dispatch_single_order_handlers_115
make catalogue
python3 -B -m unittest tests.test_node115_catalogue.CatalogueTests.test_dependency_bytes_do_not_count_as_first_party tests.test_first_party_byte_census_115 -v
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
