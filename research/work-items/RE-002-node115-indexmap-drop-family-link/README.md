# RE-002 · IndexMap drop families

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Offline static comparison of 56 complete Wave 20 indexmap drop FDEs. All are **caller-only** matches. The twelve distinct generic payload implementations still differ from the layout probes, with lengths, hashes and fixed-byte differences retained in `distinct_payloads`. The caller bytes cannot determine the original generic types. No helper, whole-crate, first-party or whole-node credit follows.

| Caller bytes per FDE | FDEs | Total bytes | Gain over registry | Shift mismatches |
| ---: | ---: | ---: | ---: | ---: |
| 205 | 17 | 3,485 | 694 | 196 |
| 307 | 14 | 4,298 | 620 | 175 |
| 306 | 10 | 3,060 | 434 | 127 |
| 300 | 15 | 4,500 | 655 | 186 |
| Total | 56 | 15,343 | 2,403 | 684 |

The [previous cleanup comparison](../RE-002-node115-indexmap-cleanup-link/) kept 52 of these as nearest-only trials and failed at 0x23118a0, 0x2ca2d50, 0x3d94c90 and 0x5b25af0. The new independent assignment resolves those 29 differing bytes. All previous independent successes are excluded. The unlinked baseline remains `ad44ac2fb4e44a55188ce134e288f31c3870ca89`.

## How addresses are selected

* Recompile the same harnesses, recover each complete unlinked body, and regenerate the outside cleanup candidate sets. Check the original hashes, FDE sizes, relocation offsets, kinds and addends. Retain the [earlier disjoint panic-site anchors](../RE-002-node115-indexmap-drop-link/) for both location fields. Every chosen descriptor pair has agreeing preceding and following outside users.
* For the 205-byte class, require the external cleanup's call to reach a 260-byte FDE with the compiler's 112-byte entry stride, the verified deallocation GOT slot and both hashbrown location loads. This leaves one distinct payload address per matching location pair, with ordered cleanup populations of six, six and five. All three counts equal the separately measured caller populations. The single external call and the two independent metadata loads identify the transfer destination. No generic helper body is credited.
* In the 307-byte class, both cleanup call instructions must reach the same outside FDE. Require two instances of the overflow branch pattern with the original GOT slot and matching locations. Assign the ordered families within each descriptor group. One group has one extra cleanup, resolved by the unique minimum total distance over all ordered omissions. The report retains those costs.
* The 306-byte and 300-byte classes use the distinct 194-byte and 172-byte cleanup templates. There are ten immediately adjacent cleanup pairs at 16-byte alignment. Restrict the outside candidates to their six payload destinations. This gives two ordered populations with 17 and 14 members. Match ranks against the 205-byte assignments and the prior 303-byte family. Require the ordering, sibling references and local caller neighborhoods to agree. Eight adjacent caller pairs independently map to adjacent cleanup pairs. Both normal and unwind paths in each outside cleanup reference the same complete payload FDE.
* Exclude all 312 original drop FDEs from the external anchor scan. No measured operand supplies a destination. The locality and ordering rules are inferences, tested against every complete caller without masking. Each alternate matching cleanup template used as a control changes the displacement, and a separate control shifts every linked field by eight.

The README and JSON preserve the distinction between a linked caller and its different payload implementation. The previous comparison remains available to audit the four failed nearest-only assignments and the other unresolved families.
## Replay

Use Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Run from the repository root and repeat in a separate build directory. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-drop-family-link
vd=research/work-items/RE-002-node115-wave20-vendored-deps-census
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked -j1 --release \
  --manifest-path "$vd/harness/Cargo.toml" --target "$target" --target-dir "$tmp/build" \
  -p hl_w20_vd_binb -p hl_w20_vd_bin
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/build/$target/release/deps"
```
