# RE-011 #3918 · first-frame provider decision

Component evm, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4c233fa9f780965319ce5e0194d77bc15664aa20 took three external cuts.
Independent MIT src/node115-transient-rollback-branches/reserve.rs now
captures them on admission and routes provider status into that same owner.
Source SHA-256 changed from
6f9aa8776dd221602d2b5048eb0195a42ed3b5a1b067244fa56ae828f500477b to
d318ac87fd12a10c74f57d33ec46b6564028cc26148935e9663ec270844a5294.
The address-growth manifest tracks the live file after replay.

## Reproduce

From root on Linux with work/ and cached locked crates, versions in offline.log.
Only independent Rust and offline checks run.

```bash
d=research/work-items/RE-011-node115-transient-rollback-branches/provider-frame-i3918
python3 "$d/replay.py" >work/provider.log
cmp work/provider.log "$d/offline.log"
bash "$d/check.sh"
```

## Evidence

offline.log retains focused Capstone bytes and FDEs, ELF text VA minus
4096 for file offsets. Driver call 0x2964595 reaches 0x29837a0. See
RE-011-node115-payer-journal-checkpoint-owner for H+624 = S and register
identity. From 0x2983f54, H+640/664/688 become three saved lengths.
H+904 increments unless all ones (0x2985cf4). Assume the intervening
path reaches provider 0x2a6ab20. Byte +88 selects 0x38 special or
zero continuation before the unsigned 5 threshold. Values 1..4 use
CMP/ADC on current depth and join with descriptor [0,8,0]. Others
subtract saved logs before slicing (borrow reaches 0x2985c91), pass
base + 80 * saved and count to 0x2a19710, drop the empty descriptor
via 0x2327fd0, install the collected triple, then call 0x29710e0 with
S and rsp+568. Normal return reloads the triple for 0x2984abf.

## Comparison and limits

Two rustc -O builds, 256 bytes times nine state/fault combinations each.
Route counts in order are 8 zero, 8 special, 32 commit, 1000 successful
reversals, 250 each short slice, collection error, single and double
log failures, 256 overflow. Compared suffix pointer/count, descriptor,
event order, all lengths, depth and restored tag-10 slot. Six source
mutations rejected. tests.log records focused checks and prior replays.
The oracle uses target immediates and prior rollback contracts. Synthetic
callbacks represent helper boundaries. Assumes valid backing and normal
empty disposal. No native unwind, continuation effects, provider internals,
byte comparison, masks, registration or gate claimed. Next resolve the
earlier 0x2984015 transfer decision and its distinct failure translation.
