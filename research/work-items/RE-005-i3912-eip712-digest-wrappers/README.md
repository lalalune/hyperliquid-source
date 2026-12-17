# RE-005-i3912-eip712-digest-wrappers

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

Twenty 564-byte node 115 functions each make one direct call to the encode_eip712 instance of one single-signer
user action. They are matched in RE-005-i3912-eip712-encode-digests. All 20 match their exact FDE extents,
relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 11,280 B, 9520/9520 non-relocation bytes,
440 relocations bound. All 20 windows are newly registered.

Each rebuilt wrapper is bound 1:1 to its node FDE. The wrapper relocation names one encode_eip712 symbol, which
names the struct_hash of one type builder, and the node FDE calls the encode_eip712 FDE of that builder. The other
20 encode_eip712 instances belong to the multisig actions. Their callers are 584 B and were registered earlier by
RE-010-i3912-payload-recovery.

## Observations

On success the wrapper copies the 32-byte digest after a zero tag. On error it renders the Eip712Error. Five arms
copy the fixed thiserror messages into a new String with reserve and memcpy. Those messages are 37, 54, 38, 39 and
26 bytes, all bound in the records. The Message arm formats through fmt::write. The wrapper then drops the error
and returns tag 1 with the String. Node 115 callers unwrap the result.

## Source

    fn digest<T: Eip712<Error = Eip712Error>>(t: &T) -> Result<[u8; 32], String> {
        let h = t.encode_eip712().map_err(|e| e.to_string())?;
        Ok(h)
    }

The driver instantiates it for the 20 single-signer types and asserts each wrapper digest equals encode_eip712.
Both builds also print 40/40 struct hashes and 40/40 encode_eip712 digests equal to independent Python values.

## Build device and controls

**Build device, not recovered source:** the driver also reserves a Vec of u64. In node 115 the String reserve
helper is called with its element size and alignment arguments. In a module where every caller passes 1 and 1,
LLVM specialises the helper and drops those arguments. Control no-reserve-device has 553 B wrappers, 0/20
matching. Control map-err-without-question-mark returns the map_err result directly and has 483 B wrappers,
0/20 matching. The extra moves in node 115 come from the question mark and Ok rewrap.

What the original source called this function, and what shared the reserve helper in node 115, is unknown.

## Reproduce

    bash research/work-items/RE-005-i3912-eip712-digest-wrappers/build.sh work/i3912/eip712-digest-wrappers-build
    python3 -B research/work-items/RE-005-i3912-eip712-digest-wrappers/verify.py --generate work/i3912/eip712-digest-wrappers-build --self-test
    python3 -B research/work-items/RE-005-i3912-eip712-digest-wrappers/controls.py

The build reuses the struct-hash-fields build with the struct-hash-bytes typed.rs. offline.log holds these
commands with their output.
