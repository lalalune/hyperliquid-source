# RE-001 | API routes and HTTP suffix construction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #3906, foundation, baseline `5cc8b654b2c49d917c0849a8028f1865866d38e4`.
The MIT Rust module, probe, comparison and earlier attempts come from
[PR #11149](https://github.com/lalalune/hyperliquid-source/pull/11149)
at `aa3f809232a9bc21b84802f8733004e7b913e34c`. This isolated migration
uses the existing scheduled and registration readers and adapts the PR's
worker table check. The original [validation](validation.txt) is historical.
Only static analysis, offline builds and local tests were used.

## Labels and addresses

The client adapter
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
[Two edition 2021 builds](offline.log) reproduce 1,165 first-party bytes
including 1,015 raw equal bytes. All 1,013 bytes outside relocations
match. Three dependency bodies add 211 bytes. The [records](records.json)
and [rebuilt bytes](rebuilt.hex) retain operands and raw comparisons.
Only the four bytes of each ELF relocation are masked. The verifier
checks the dispatch labels, templates, configuration storage, Once
methods, source locations and callers separately. The base tests
include missing-key, exact-case, IPv4, IPv6 and scoped socket controls.
No configuration reads, live requests, captured execution or full component
identity claim. New code is MIT. Dependencies retain upstream licenses.

## Independent placement and registry

The [placement pass](place.py) reads the [object inputs](placement.json)
before comparing code. It finds one aligned table in .rodata whose six
signed words plus the table address reach the compiler's arm offsets at
the Display VA. The five unmerged labels in section order form one unique
string and the 16-byte public label occurs once. For the socket adapter,
the two symbol names select previously [linked core functions](../RE-002-node115-std-vtable-link/linked-comparison.json)
and unique RELATIVE slots in .got. Each field uses S + A - P with addend
−4. The offline test zeros both target functions and replays all nine fields.

| ELF VA range, exclusive end | Object raw | Registered result |
| --- | ---: | --- |
| 0x154afa0..0x154b3ac | 914/1036 | 912/912 outside 31 PC32 and GOTPCREL fields |
| 0x1551630..0x15516b1 | 101/129 | 129/129 raw |
| 0x1560930..0x156094d | 21/29 | 29/29 raw, rust-core |

These three ranges were disjoint from every baseline entry. The two
Once callbacks already have sysroot entries. All 79 earlier L1Map ranges
also have exact registry bounds. None of those receive additional credit.
The suffix panic uses the right filename tail but the reconstructed
line and column are 43 and 27. Independent suffix placement, initializer
identity and unwind and data closure remain open. No gate change.

## Replay

From the repository root with cached locked dependencies, Python 3.12
and rustc 1.95.0 on Linux x86-64. The driver uses tikv-jemallocator 0.6.0,
ThinLTO, optimization level 3 and checked overflow.

```sh
p=research/work-items/RE-001-node115-foundation-api-url
export CARGO_TARGET_DIR="$PWD/work/pack-replay"
cargo +1.95.0 build --release --locked --offline --manifest-path "${p%-api-url}-calendar-parse/Cargo.toml"
for i in a b; do
    bash "$p/build.sh" "work/api-route-$i" "$CARGO_TARGET_DIR/release/deps"
    python3 -B "$p/verify.py" "work/api-route-$i"
done
unset CARGO_TARGET_DIR
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
python3 -B -m unittest -v tests.test_foundation_api_url_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
