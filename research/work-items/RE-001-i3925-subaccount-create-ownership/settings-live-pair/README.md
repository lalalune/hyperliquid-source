# RE-010 #3925 · Both settings reads from the creation return

Vaults, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference 222005b74705fb0168d685e548a49d5494a5edfb. MIT.

## Reproduce

From repository root, Python 3.12.3, binutils 2.42, rustc 1.95.0.

```sh
q=research/work-items/RE-001-i3925-subaccount-create-ownership/settings-live-pair
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | cmp - "$q/offline.log"
```

## Evidence

[Reentry](../settings-reentry/) supplied the comparison inputs. [Pair](pair.py)
starts at ELF VA 0x285cbbe with a synthetic tag 418 return and stops before
0x285d01d. Both calls at 0x285cc29 and 0x285cc51 resolve through 0x64e6a50
to 0x3c18260. The same state+0x888 table supplies both reads through
0x4716f00 and receives the conditional write through 0x26f6360.
R12 and R14 retain capacity and pointer despite the child read overwriting
the creation buffer. The key at rsp+0x20 survives. [Log](offline.log)
records FDEs, instruction bytes and cases in old bucket count, write bit,
two concatenated 25-byte inputs and resulting child prefix order.
Each input has key, marker selector and little-endian u32 kind.
Selector 2 models a last-byte miss, 254 and 255 select reserved actors.
Actual row markers have an extra high bit at position 8.

## Implementation and comparison

[Dual growth](../settings-dual-growth/) supplies a moved, exact-capacity
map. Replace first and last row payloads with fixtures. Compare both
initialized results to [Rust reader](../settings-read/driver.rs), then
compare the physical copy using [Rust writer](../settings-write/write.rs)
on the observed buffers. Inactive fields and padding have no logical
comparison. Every live 256-byte row, index and descriptor is checked.
Equal settings retain marker 257 and original padding. A changed active
kind installs marker 1 and copies actor stack padding (cd fill here).
The three independent std fixture programs each build identically twice.

## Results and limitations

72/72 cases passed with 60 writes and 12 skips. Changing 0x285cc32 from
30 to 2c broke the child key and 0x285cbdd from a0 to 98 broke ownership.
Static interpretation only. Supplied hash tokens, allocation and memory
hooks remain. No claim that all combinations arise during creation.
No compiled comparison, masks, registry or gate request. Next follow the
child through the state+0x968 occupied entry after this join.
