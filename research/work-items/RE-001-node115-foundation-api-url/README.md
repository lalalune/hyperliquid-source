# RE-001 | API routes and HTTP suffix construction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with integrated changes.
Only static analysis, offline builds and local tests were used.

## Labels and addresses

The [client adapter](../RE-001-node115-foundation-production/README.md)
loads the packed selector at `0x155f8df`. The [prior command analysis](../RE-015-build-selection-115/README.md)
identified the four possible labels. Both HTTP users at `0x2ae8057` and
`0x2cb3857` use the same packed selector and pass its low word into
`0x154afa0`. Each prepends `http` to the returned suffix. The x86-64
shift uses the low two input bits after multiplying by 16. The [tests](../../../src/node115-base/src/api_url.rs)
exercise all 256 machine-byte inputs. This does not establish that all
256 values occur at runtime.

| Input modulo 4 | Word | Display | Suffix |
| --- | --- | --- | --- |
| 0 | 6 | Local | `://localhost:3001/` |
| 1 | 4 | XyzSandbox | `://{WebSandbox IPv4}:3001/` |
| 2 | 3 | XyzTestnet | `s://api.hyperliquid-testnet.xyz/` |
| 3 | 2 | Xyz | `s://api.hyperliquid.xyz/` |
| Other constructor | 5 | XyzSandboxPublic | `://{WebSandboxPublic IPv4}:3001/` |
| Other constructor | 0 or 1 | Custom | `://{SocketAddr}/` |

Subtraction of 2 with an unsigned fallback to index 5 gives six arms.
The [verifier](verify.py) resolves all signed offsets in the two tables
at `0x466d10` and `0x466d28` against rebuilt code labels. The custom
formatter at `0x1560930` selects SocketAddrV4 at +2 and SocketAddrV6
at +4 by the low word. Scope IDs and brackets follow Rust Display.

Only the sandbox arms force the lazy cell at `0x64f0210`. Both search
the same tree at +400. The search compares 24-byte string keys, reads
a four-byte value at node +272 and formats it as IPv4. A missing key
uses base/src/api_url.rs line 90 column 38. The [configuration fixture](config.rs)
models the surrounding bytes as opaque storage with a real BTreeMap and
a LazyLock state at +448. Its empty initializer is a probe. The target
initializer at `0x1568b20` is outside this comparison. The public function
takes a lazy map provider. Existing offline callers of the three fixed
URLs retain their original interface, including the older WebSandbox
name for localhost.

## Comparison

The [earlier attempts](earlier.json) include a 59-byte label lookup and
two 1,036-byte builds that still differed in branch or cleanup placement.
Formatting the local port and directly owning the two fixed remote
suffixes reproduces both the lookup branches and the cold paths.
[Two offline builds](validation.txt) reproduce 1,165 first-party bytes
including 1,015 raw equal bytes. All 1,013 bytes outside relocations
match. Three dependency bodies add 211 bytes. The [records](records.json)
and [rebuilt bytes](rebuilt.hex) retain operands and raw comparisons.
Only the four bytes of each ELF relocation are masked. The verifier
checks the dispatch labels, templates, configuration storage, Once
methods, source locations and callers separately. The 131 default tests
include missing-key, exact-case, IPv4, IPv6 and scoped socket controls.
No configuration reads, live requests, captured execution or full component
identity claim. New code is MIT. Dependencies retain upstream licenses.

## Replay

```sh
p=research/work-items/RE-001-node115-foundation-api-url
for i in a b; do
    w=work/api-route-$i
    CARGO_TARGET_DIR="$PWD/$w/alloc" cargo +1.95.0 build --release --locked --offline \
        --manifest-path "${p%-api-url}-registration/Cargo.toml" -j2
    bash "$p/build.sh" "$w/out" "$w/alloc/release/deps"
    python3 -B "$p/verify.py" "$w/out"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml -j2
```
