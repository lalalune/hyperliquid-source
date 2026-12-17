//! Node #115 0x1509b70, after repeat admission. See RE-015-node115-constants-lazy-selectors/
//! critical-location for the two Once paths, descriptor names and branch destinations.
use global_constants::{AwsName, STATIC_CONFIG};
use std::{env, fs, process::Command};

// The +0x120 count already advanced. Only the additional +0x160 table is conditional.
// R8B is the first flag, distinct from the combined flag in R9B.
fn should_count_critical_location(first: bool, ignored: bool) -> bool {
    first && !ignored && STATIC_CONFIG.aws_name.matches_bitmask(18, 0x4e221)
}

#[test]
fn critical_location_dispatch() {
    const CASE: &str = "GLOBAL_CONSTANTS_CRITICAL_NAME";
    if let Ok(name) = env::var(CASE) {
        assert_eq!(env::current_dir().unwrap(), env::var_os("HOME").unwrap());
        // 0x150a1b8 bypasses even the Once load. An early force creates hl and
        // caches the default before the test installs the selected configuration.
        for (first, ignored) in [(false, false), (false, true), (true, true)] {
            assert!(!should_count_critical_location(first, ignored));
        }
        assert!(!std::path::Path::new("hl").exists());
        if !name.is_empty() {
            fs::create_dir("cham").unwrap();
            fs::create_dir("cham/code").unwrap();
            fs::write(
                "cham/code/static_config",
                format!(r#"{{"aws_name":"{name}"}}"#),
            )
            .unwrap();
        }
        // Spellings from the relocated descriptors, independent of the Rust tag order.
        let selected = matches!(
            name.as_str(),
            "Ec" | "NodeTestnet" | "Ea" | "EaTx" | "HeavyTestnet" | "HeavyMainnet" | "Ee"
        );
        assert_eq!(should_count_critical_location(true, false), selected);
        if should_count_critical_location(true, false) {
            // The selected +0x160 lookup hashes a byte slice and a separate u32.
            // These #115 vectors straddle the overlapping tail and paired-block loop.
            let key: Vec<_> = (0..49).map(|i| (i * 197 + 123) as u8).collect();
            for (len, hash) in [
                (0, 0x5f14_c486_5f72_a7f2),
                (3, 0x7816_cd69_e03d_4755),
                (4, 0x0868_589a_15b0_9121),
                (7, 0x2cad_2d88_737d_dcb8),
                (8, 0xdc4e_c86c_9010_c6e1),
                (16, 0xf222_de16_c4e4_28c2),
                (17, 0xac8a_8df8_8453_0dfc),
                (32, 0xd56f_d626_99f1_1076),
                (33, 0x026c_9bc3_be27_5f92),
                (48, 0xc957_748e_7e0e_d93e),
                (49, 0xea39_d312_ba31_742f),
            ] {
                assert_eq!(location::location_hash(&key[..len], u32::MAX), hash);
            }
        }
        let expected = if name.is_empty() { "NvTestnet" } else { &name };
        assert_eq!(STATIC_CONFIG.aws_name.as_str(), expected);
        for first in [false, true] {
            for ignored in [false, true] {
                assert_eq!(
                    should_count_critical_location(first, ignored),
                    first && !ignored && selected
                );
            }
        }
        return;
    }

    // Fresh production LazyLock for every spelling and the missing-file default.
    let home = env::temp_dir().join(format!("gc-critical-{}", std::process::id()));
    for name in AwsName::ALL.map(AwsName::as_str).into_iter().chain([""]) {
        fs::create_dir(&home).unwrap();
        let output = Command::new(env::current_exe().unwrap())
            .args(["--exact", "critical_location_dispatch"])
            .current_dir(&home)
            .env("HOME", &home)
            .env(CASE, name)
            .output()
            .unwrap();
        fs::remove_dir_all(&home).unwrap();
        assert!(
            output.status.success(),
            "{name:?}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[path = "critical_location/location.rs"]
mod location;
