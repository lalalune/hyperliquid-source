# RE-008 #3926 · Resolving the two quorum collections

Consensus use of rust-alloc, Linux x86-64 node #115 only,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 853bce259087af3f05931eb596740c5093b72fc5. Static MIT replay.
Earlier base 60ec7a248f7f44130c846f712942d8bd621179e3 had stale generated
byte coverage. No shared files changed here.

## Reproduce

From repository root, with Capstone 5, pyelftools 0.33 and cached locked
allocator dependencies. Versions and hashes appear in trace.log. If
pyelftools is missing, use the first two commands.

```sh
uv pip install --target work/elf3926 --index-url https://pypi.org/simple pyelftools==0.33
export PYTHONPATH=work/elf3926
p=research/work-items/RE-008-node115-stake-count-gate
d=$p/collector-call-placement
bash "$p/collector-jemalloc-placement/run.sh"
bash "$p/collector-wide-iterator/build.sh"
python3 "$p/collector-wide-iterator/place.py"
(cd research/work-items/RE-001-node115-borrowed-address-sets && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py"
cargo test --locked --offline --manifest-path src/node115-stake-count-gate/Cargo.toml
```

After the initial missing module, resumed with python3 on
collector-jemalloc-placement/place.py using both completed probe builds.
Both wide projection test profiles and all nine Cargo tests passed.
Only offline Rust tests execute. Tests and helper comparisons are excerpted in checks.log.

## Evidence and comparison

Both calls in the complete 0x28aa050 FDE, at 0x28aa136 and 0x28aa2a3,
use the same 96-byte row collector. All bounds in trace.log are half-open
ELF VAs from GNU readelf frames. RE-001-node115-borrowed-address-sets
already demonstrated 1130/1177 raw and 1125/1125 outside fields. Reuse
its authenticated linked wide Rust body and RELA records from the two
ThinLTO builds. This run rebuilds the iterator, bulk builder and long sort
using the sibling packets and checks the stored reserve and short sort
placements. All five complete helper comparisons pass.

The new comparison resolves all 13 collector operands by source role,
without reading the collector's destination fields as inputs. For PLT32
use the selected entry and for GOTPCREL use the unique RELATIVE slot.
Check the resume stub through its JUMP_SLOT. Normalize the section-symbol
reserve addend 135020 against its source section base to recover the
function entry before rebinding. Each effective displacement is entry or
slot minus field VA minus four. The step trampoline maps to the actual
iterator by role. This combines distinct builds and known helper mappings.
It does not show a single link reproducing the graph.

The wide peer at 0x22bb880 corroborates eleven bindings. Keeping its
builder and sort instead loses five bytes at two fields. Selecting
0x1cdcdb0 and the unique slot for 0x4f3cef0 gives **1177/1177** at
0x22bdfa0..0x22be439 with no masks. The narrow input fails, as does
each individual byte flip in the placed result. See trace.log for source
and placed hex, each equal placed byte also being the target byte.

Controller candidate for node115-borrowed-address-set-22bdfa0 in
dep-rust-alloc-02 is work/3926-22bdfa0.placed at offset zero, replacing
the partial comparison only. No new denominator or gate. Original private
types, allocator and panic bodies, unwinding, vtables, integrated execution
and full ELF identity remain open. Next check both cleanup calls after the
two predicate returns.
