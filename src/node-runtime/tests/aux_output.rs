use chrono::NaiveDateTime;
use global_constants::{AwsName, ChainName};
use node_runtime::aux::{AuxOutput, Step, WriterMode};
use node_runtime::{AuxStreamConfig, OutputSettings};
use node115_base::timespec_difference::Timestamp;
use std::{cell::Cell, fs};

const MATRIX: &str =
    include_str!("../../../research/work-items/RE-012-node115-aux-output/writers.tsv");
const FLAGS: [&str; 12] = [
    "write-trades",
    "write-fills",
    "write-raw-book-diffs",
    "write-order-statuses",
    "write-misc-events",
    "write-hip3-oracle-updates",
    "write-system-and-core-writer-actions",
    "disable-output-file-buffering",
    "batch-by-block",
    "stream-with-block-info",
    "serve-evm-rpc",
    "serve-info",
];

fn settings(word: u16, user: Option<&[u8]>) -> OutputSettings {
    OutputSettings::read(
        |flag| {
            let bit = FLAGS.iter().position(|&name| name == flag).unwrap() + 1;
            word & (1 << bit) != 0
        },
        |key| match key {
            "write-user-clearinghouse-states" => user,
            "replica-cmds-style" => Some(b"actions"),
            _ => unreachable!(),
        },
    )
    .unwrap()
}

#[test]
fn every_writer_mask_and_mode_matches_constructor_order() {
    let mut seen = [false; 512];
    for row in MATRIX.lines().skip(1) {
        let col: Vec<_> = row.split('\t').collect();
        let word: u16 = col[0].parse().unwrap();
        let index = usize::from((word >> 1) & 127 | (word >> 2) & 384);
        assert!(!seen[index]);
        seen[index] = true;
        let user = match col[4] {
            "-" => None,
            "" => Some(b"".as_slice()),
            "6163636f756e74" => Some(b"account".as_slice()),
            "66616c7365" => Some(b"false".as_slice()),
            _ => unreachable!(),
        };
        let output = settings(word, user);
        let config = AuxStreamConfig::from(&output);
        if col[2] == "conflict" {
            assert!(config.validate().is_err());
            continue;
        }
        config.validate().unwrap();
        assert_eq!(output.serve_evm_rpc, col[3] == "1");
        assert_eq!(
            col[6] == "1" || output.disable_output_file_buffering,
            col[7] == "1"
        );
        let mut requested = Vec::new();
        for (base, mode, dir) in config.writers() {
            let expected = match base {
                "evm_block_and_receipts" | "dex_user_clearinghouse_states" => WriterMode::Plain,
                _ => match col[2] {
                    "plain" => WriterMode::Plain,
                    "batch" => WriterMode::BatchByBlock,
                    "stream" => WriterMode::StreamWithBlockInfo,
                    _ => unreachable!(),
                },
            };
            assert_eq!(mode, expected, "{row}");
            requested.push(dir);
        }
        assert_eq!(requested.join(","), col[1], "{row}");
    }
    assert!(seen.into_iter().all(|v| v));
}

fn at(s: &str) -> NaiveDateTime {
    s.parse().unwrap()
}

#[test]
fn conflict_sets_flush_before_rejection_and_hourly_files_obey_per_writer_flags() {
    let home = std::env::temp_dir().join(format!("node-aux-flush-{}", std::process::id()));
    let root = home.to_str().unwrap();
    let now = at("2024-02-29T23:59:59");
    let later = at("2024-03-01T00:00:00");
    // A rejected setter still stores the global byte. Opening another
    // setter with buffering enabled leaves that process preference intact.
    let conflict = std::panic::catch_unwind(|| {
        AuxOutput::<()>::open(
            settings(0x700, None),
            root,
            AwsName::Ec,
            false,
            || unreachable!(),
            || unreachable!(),
            |_| unreachable!(),
            |_| unreachable!(),
        )
    });
    let Err(reason) = conflict else {
        panic!("conflicting modes")
    };
    let message = reason
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| reason.downcast_ref::<&str>().copied());
    assert_eq!(
        message,
        Some(node_runtime::AUX_BATCH_VS_STREAM_CONFLICT_MSG)
    );
    assert!(!home.exists());
    fs::create_dir(&home).unwrap();
    let mut state = AuxOutput::<()>::open(
        settings(0x404, Some(b"")),
        root,
        AwsName::Ec,
        false,
        || now,
        || unreachable!(),
        |_| unreachable!(),
        |_| unreachable!(),
    );
    assert!(state.rpc.is_none() && !state.has_replica_bucket);
    assert_eq!(state.user_clearinghouse_states, Some(vec![]));
    assert!(
        state
            .steps
            .sample(
                Step::BeginBlock(0),
                &mut Timestamp::new(0, 0).unwrap(),
                || unreachable!(),
                || unreachable!()
            )
            .is_none()
    );
    let dirs = [
        "node_fills_streaming",
        "node_twap_statuses_streaming",
        "evm_block_and_receipts",
        "dex_user_clearinghouse_states",
    ];
    assert_eq!(state.writers.len(), dirs.len());
    for (writer, dir) in state.writers.iter_mut().zip(dirs) {
        let stream = &mut writer.stream;
        let folder = home.join("data").join(dir);
        assert_eq!(stream.directory(), folder.to_str().unwrap());
        assert!(!folder.join("20240229").exists());
        let file = folder.join("hourly/20240229/23");
        stream.write_record(&now, b"one\n");
        stream.write_record(&now, b"two\n");
        let visible = if dir == "dex_user_clearinghouse_states" {
            b"one\n".as_slice()
        } else {
            b"one\ntwo\n".as_slice()
        };
        assert_eq!(fs::read(&file).unwrap(), visible);
        stream.write_record(&later, b"next\n");
        assert_eq!(fs::read(&file).unwrap(), b"one\ntwo\n");
        assert_eq!(
            fs::read(folder.join("hourly/20240301/0")).unwrap(),
            b"next\n"
        );
    }
    drop(state);
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn rpc_columns_precede_evm_file_and_bucket_follows_last_clock() {
    let home = std::env::temp_dir().join(format!("node-aux-rpc-{}", std::process::id()));
    fs::create_dir(&home).unwrap();
    let now = at("2024-01-01T01:02:03");
    let ticks = Cell::new(0);
    for (aws, key, present) in [
        (AwsName::NodeTestnet, Some(ChainName::Testnet), true),
        (AwsName::Ee, Some(ChainName::Mainnet), false),
        (AwsName::NvTestnet, None, false),
    ] {
        ticks.set(0);
        let called = Cell::new(false);
        let mut out = AuxOutput::open(
            settings(0xafe, Some(b"false")),
            home.to_str().unwrap(),
            aws,
            true,
            || {
                ticks.set(ticks.get() + 1);
                now
            },
            || unreachable!(),
            |columns| {
                assert_eq!(ticks.get(), 24);
                assert_eq!(columns, [23, 21, 22]);
                columns
            },
            |chain| {
                assert_eq!(ticks.get(), 30);
                assert_eq!(Some(chain), key);
                called.set(true);
                present
            },
        );
        assert_eq!(out.rpc, Some([23, 21, 22]));
        assert_eq!(ticks.get(), 30);
        assert_eq!(called.get(), key.is_some());
        assert_eq!(out.has_replica_bucket, present);
        assert_eq!(
            out.user_clearinghouse_states.as_deref(),
            Some(b"false".as_slice())
        );
        assert_eq!(out.writers.len(), 10);
        assert!(
            out.writers[8]
                .stream
                .directory()
                .ends_with("/evm_block_and_receipts")
        );
        assert!(
            out.steps
                .sample(
                    Step::BeginBlock(0),
                    &mut Timestamp::new(0, 0).unwrap(),
                    || Timestamp::new(1, 0).unwrap(),
                    || now
                )
                .is_some()
        );
    }
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn rpc_alias_is_scoped_to_a_run_command() {
    let err = node_runtime::parse_args(&["--chain", "Mainnet", "serve-eth-rpc"]).unwrap_err();
    assert!(
        err.to_string()
            .contains("unknown subcommand: serve-eth-rpc")
    );
    for mode in ["run-validator", "run-non-validator"] {
        let command = node_runtime::parse_args(&[
            "--chain=Mainnet",
            mode,
            "--serve-eth-rpc",
            "--write-fills",
            "--stream-with-block-info",
            "--write-user-clearinghouse-states=",
        ])
        .unwrap()
        .command;
        let output = match command {
            node_runtime::Command::RunValidator { output }
            | node_runtime::Command::RunNonValidator { output } => output,
            _ => panic!(),
        };
        assert!(output.serve_evm_rpc);
        let cfg = AuxStreamConfig::from(&output);
        assert_eq!(
            cfg.writers().map(|(_, _, dir)| dir).collect::<Vec<_>>(),
            [
                "node_fills_streaming",
                "node_twap_statuses_streaming",
                "evm_block_and_receipts",
                "dex_user_clearinghouse_states",
            ]
        );
    }
}
