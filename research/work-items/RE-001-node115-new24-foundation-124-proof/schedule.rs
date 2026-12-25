// MIT. Run only the source-built crates against decoded caller inputs.
use reth_chainspec::{ChainSpecBuilder, EthereumHardfork::*, ForkCondition::*, Genesis, U256};

fn main() {
    let keys = [
        Frontier,
        Homestead,
        Dao,
        Tangerine,
        SpuriousDragon,
        Byzantium,
        Constantinople,
        Petersburg,
        Istanbul,
        MuirGlacier,
        Berlin,
        London,
        ArrowGlacier,
        GrayGlacier,
        Paris,
        Shanghai,
        Cancun,
    ];
    let mut builder = ChainSpecBuilder::new().chain(1).genesis(Genesis::default());
    for arg in std::env::args().skip(1) {
        let (key, tag) = arg.split_once('/').unwrap();
        let condition = match tag {
            "2" => Block(0),
            "0" => TTD {
                activation_block_number: 0,
                fork_block: None,
                total_difficulty: U256::ZERO,
            },
            "4" => Timestamp(0),
            _ => panic!("unexpected caller condition"),
        };
        builder = builder.with_fork(keys[key.parse::<usize>().unwrap()], condition);
    }
    let spec = builder.build();
    assert_eq!(spec.paris_block_and_final_difficulty, Some((0, U256::ZERO)));
    assert!(spec.genesis_header.header.withdrawals_root.is_some());
    assert_eq!(spec.genesis_header.header.blob_gas_used, Some(0));
    let rows = spec
        .hardforks
        .forks_iter()
        .map(|(key, condition)| {
            assert_eq!(spec.hardforks.get_by_name(key.name()), Some(condition));
            key.name()
        })
        .collect::<Vec<_>>();
    println!("{}", rows.join(" "));
}
