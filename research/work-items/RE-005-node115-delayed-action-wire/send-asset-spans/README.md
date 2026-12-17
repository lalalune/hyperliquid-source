# RE-005 #3912 sendAsset string order

Action-wire, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e356ff0db5190fdf00b8e02d78245f3292947d81. Independent MIT Rust in src/node115-signed-action-four-field/src/string_record.rs
(SHA-256 91d98f3b807ff2149d280036397b83eef29599382f35334860ba940e94c65a40), unchanged Cargo.lock.

## Evidence

Change types: non-ui

Runtime logs: offline.log records Python, Capstone and rustc versions,
dispatcher prefix, slot and full FDE instructions with bytes (ELF VA,
code offset VA minus 4096). Word 0xcb selects slot 69 at 0x6096f0.
0x2bcc512 skips eight bytes and 0x2bcc577 calls [0x2407270,0x240770b).
The six capacity/pointer/length triples start at payload +0,24,48,72,96,120.
After destination, sourceDex, destinationDex and token, 0x2407544
and 0x2407548 load +104/+112 into rdx/rcx for the amount writer
[0x24599a0,0x2459a8e). fromSubAccount follows. The ID at +144 and
chain byte at +184 precede these fields on wire. Nonce +176 goes last.

Proof of change: before.log records the previous rejection. 168/168
outputs matched static x86 interpretation including the amount helper.
Both modes, four chain values and seven rotating lengths per descriptor
including 31/32 and 255/256. 1512/1512 adapter rejections cover truncation,
chain, high tag and six oversized lengths. tests.log has 20 passes per profile.

## Reproduce

From repository root on Linux with Python assertions enabled

```sh
p=research/work-items/RE-005-node115-delayed-action-wire/send-asset-spans
python3 "$p/compare.py" | diff - "$p/offline.log"
for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Uses adjacent builder-fee-address, usd-send-withdraw, wei-record-dispatch
and string-record-bodies/probe.rs (rustc -O --edition=2021) with RE-015
synthetic buffers and modeled allocation/copies. No captured execution,
invalid native memory claims, compiled comparison, masks, helper/relocation
closure or gate request. Next compare the complete delayed caller.
