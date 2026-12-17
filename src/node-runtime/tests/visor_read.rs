use chrono::NaiveDateTime;
use node_runtime::{
    Chain, GossipConfigInner,
    gossip_config::GossipConfigFile,
    net_utils::rw_lock::ProfiledRwLock,
    stream_msg::{SlowAbciReader, VisorStateInput},
};
use std::{cell::Cell, panic::catch_unwind, time::Duration};

fn compact() -> Vec<u8> {
    let mut image = vec![0xa5; 0x42c8];
    for (i, v) in [
        (0x10, 9u64),
        (0x18, 27),
        (0x28, 98),
        (0x10e8, 1),
        (0x10f0, u64::MAX),
    ] {
        image[i..i + 8].copy_from_slice(&v.to_le_bytes());
    }
    for (i, v) in [(0x60, 0x00fc_16e3u32), (0x64, 86399), (0x68, 1_123_000_000)] {
        image[i..i + 4].copy_from_slice(&v.to_le_bytes());
    }
    image
}

fn time(s: &str) -> NaiveDateTime {
    s.parse().unwrap()
}

#[test]
fn compact_fields_and_checked_boundary() {
    let mut image = compact();
    let project = VisorStateInput::from_compact_image;
    let value = project(&image).unwrap();
    assert_eq!(
        value,
        VisorStateInput {
            hardfork_version: 27,
            initial_height: 9,
            height: 98,
            scheduled_freeze_height: Some(u64::MAX),
            consensus_time: time("2016-12-31T23:59:60.123"),
        }
    );
    image[0x10e8] = 0;
    assert_eq!(project(&image).unwrap().scheduled_freeze_height, None);
    assert!(project(&image[..0x42c7]).is_none());
    image.push(0);
    assert!(project(&image).is_none());
    for (at, value) in [
        (0x10e8, 2u32),
        (0x10ec, 1),
        (0x60, 0),
        (0x60, 0x00fc_16e2),
        (0x60, 0x00fc_16f3),
        (0x64, 86400),
        (0x64, 86398),
        (0x68, 2_000_000_000),
    ] {
        let mut bad = compact();
        bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert!(project(&bad).is_none(), "offset {at:x}");
    }
}

#[test]
fn clock_order_and_shared_counter_with_rollback() {
    let initial = VisorStateInput::from_compact_image(&compact()).unwrap();
    for tracking in [true, false] {
        let runner = SlowAbciReader::new(if tracking {
            ProfiledRwLock::with_tracking("slow", initial, Duration::from_secs(60))
        } else {
            ProfiledRwLock::new("slow", initial)
        });
        let wall = time("2016-12-31T23:59:60.123");
        let end = time("1971-01-01T00:01:00");
        let stage = Cell::new(0);
        assert_eq!(runner.read_count(), (525600, 0));
        let result = runner.get_visor_state(
            |input| {
                assert_eq!(stage.replace(1), 0);
                *input
            },
            || match stage.get() {
                1 => {
                    assert_eq!(runner.read_count(), (525600, 0));
                    stage.set(2);
                    wall
                }
                2 => {
                    // The guard must be gone by the counter clock.
                    runner.engine.write().height = 99;
                    stage.set(3);
                    end
                }
                _ => unreachable!(),
            },
        );
        assert_eq!(stage.get(), 3);
        assert_eq!(result.height, 98);
        assert_eq!(result.wall_clock_time, wall);
        assert_eq!(runner.read_count(), (525601, 1));
        assert_eq!(
            runner.read("other", || time("1969-12-31T23:59:59"), |s, _| s.height),
            99
        );
        assert_eq!(runner.read_count(), (525601, 2));
        assert_eq!(runner.get_visor_state(|s| *s, || end).height, 99);
        assert_eq!(runner.read_count(), (525601, 3));
        let failure =
            catch_unwind(|| runner.get_visor_state(|_| panic!("read failed"), || unreachable!()));
        assert!(failure.is_err());
        assert_eq!(runner.read_count(), (525601, 3));
        assert_eq!(runner.engine.read_count(), 4);
        runner.get_visor_state(|s| *s, || wall);
        assert_eq!(runner.read_count(), (24720480, 1));
    }
}

#[test]
fn concurrent_readers_share_one_completed_count() {
    let runner = SlowAbciReader::new(ProfiledRwLock::new("slow", compact()));
    let now = time("1971-01-01T00:01:00");
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..128 {
                    let state = runner.get_visor_state(
                        |image| VisorStateInput::from_compact_image(image).unwrap(),
                        || now,
                    );
                    assert_eq!(state.consensus_time, time("2016-12-31T23:59:60.123"));
                }
            });
        }
    });
    assert_eq!(runner.read_count(), (525601, 1024));
}

#[test]
fn read_timing_name_is_outside_the_six_gossip_fields() {
    let raw = r#"{"root_node_ips":[{"Ip":"127.0.0.1"}],"chain":"Local","try_new_peers":true,"slow_abci_engine_read_increment":99}"#;
    let resolved = GossipConfigFile::from_json(raw)
        .unwrap()
        .into_runtime()
        .unwrap();
    assert_eq!(
        resolved,
        GossipConfigInner::default_for_chain(Chain::Local, vec![[127, 0, 0, 1].into()]).unwrap()
    );
    assert_eq!(
        format!("{resolved:?}"),
        "GossipConfigInner { root_node_ips: [Ip(127.0.0.1)], try_new_peers: true, chain: Local, reserved_peer_ips: {}, n_gossip_peers: None, split_client_blocks: false }"
    );
}
