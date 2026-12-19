// Two failure records add a final owned text field to the successful cases.
clocked!(evm_fail, KvsFailed, (Label, NodeIp, f64, String));
clocked!(abci_fail, AbciFailed, (Label, NodeIp, bool, f64, String));
const _: () = {
    assert!(size_of::<KvsFailed>() == 56 && size_of::<AbciFailed>() == 56);
};
