node115-risk-outcome-rmp

Independently authored Rust (MIT) for the node 115 risk OutcomeSpec and OutcomeEntry MessagePack
serializers 0x2bb0220, 0x2bb0660, 0x2bb1880, 0x2bb1ad0 (deployer as a bare H160) and 0x3c02f50, 0x3c04aa0,
0x4d797f0, 0x4d79da0, 0x4d7aa20, 0x4d7adf0 (deployer as the OutcomeDeployer newtype), via serde derive and
rmp-serde 1.3.0. Evidence and comparison: research/work-items/RE-007-node115-risk-outcome-rmp.
OutcomeDeployer over [u8; 20] and Cell<u64> are build devices (see the packet README); type names other
than SideMap and OutcomeDeployer are stand-ins.
