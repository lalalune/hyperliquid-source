use evm::{precompiles::dispatch_read_precompile, read_precompile_address, ReadPrecompileOutput};
use std::collections::BTreeSet;

#[test]
fn disabled_keys_only_intercept_registered_reads() {
    let unknown = read_precompile_address(0x0815);
    let block = read_precompile_address(0x0809);
    let disabled = BTreeSet::from([unknown, block]);
    let route =
        |key| dispatch_read_precompile(key, &disabled, &[], 2056, 42, |_, _, _| unreachable!());
    assert_eq!(route(&unknown), None);
    assert_eq!(route(&block), Some(ReadPrecompileOutput::OutOfGas));
}

#[test]
fn enabled_read_preserves_callback_error() {
    let key = read_precompile_address(0x0813);
    let result =
        dispatch_read_precompile(&key, &BTreeSet::new(), &[7], 1001, 0, |id, input, gas| {
            assert_eq!((id, input, gas), (0x0813, &[7][..], 1001));
            ReadPrecompileOutput::Error("fixture".into())
        });
    assert_eq!(result, Some(ReadPrecompileOutput::Error("fixture".into())));
}
