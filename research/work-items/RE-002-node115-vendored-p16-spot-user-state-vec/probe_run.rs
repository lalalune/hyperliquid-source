    all::<SpotUserStates>();
    pin_ser::<book::ScaledAndRawVlm, Vec<u8>, rmp_serde::config::DefaultConfig>();
    pin_ser::<book::ScaledAndRawVlm, Vec<u8>, rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>>();
