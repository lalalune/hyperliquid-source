//! Direct dependencies of common run startup in the offline #115 reconstruction.

use std::{borrow::Cow, net::Ipv4Addr};

use global_constants::ChainName;
use node115_base::api_url::ApiUrlKind;
use node115_base::build_mode::BuildMode;
use node115_base::cid::Cid;
// One import per startup dependency. Derive the reported package names from
// those bindings so dropping a startup input leaves an unused import error.
macro_rules! startup_inputs {
    ($($package:literal => $entry:path),+ $(,)?) => {
        $(
            #[deny(unused_imports)]
            use $entry;
        )+

        /// Direct package inputs shared by run-validator and run-non-validator
        /// through workspace_health. Excludes optional restore, serving, block
        /// execution, transitive dependencies, and test-only probes.
        pub fn startup_crates() -> &'static [&'static str] {
            &[$($package),+]
        }
    };
}

startup_inputs! {
    "node115-startup-output" => node115_startup_output::OutputSettings,
    "node-runtime" => node_runtime::aux::AuxStreamConfig,
    "global-constants" => global_constants::ChainDisplay,
    "node115-base" => node115_base::time::split_unix_day_seconds,
    "bincode-fork" => bincode_fork::encode_to_vec,
    "net-utils" => net_utils::compress_prepend_size,
}

// parse_args reads the output settings and validates the derived auxiliary
// configuration before main calls workspace_health. Bind both field types
// here without running the parser a second time or inventing input flags.
const _: fn(&crate::cli::ParsedCommand) = |cmd| {
    let _: &Option<OutputSettings> = &cmd.output_settings;
    let _: &Option<AuxStreamConfig> = &cmd.aux_config;
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceHealth {
    pub chain: String,
    pub api_url: Option<Cow<'static, str>>,
    pub bridge_cid: &'static str,
    pub usdc_cid: &'static str,
    pub build_mode: &'static str,
    pub epoch_packed_date: u32,
    pub bincode_roundtrip_len: usize,
    pub linked_subsystems: Vec<&'static str>,
}

/// Resolve the HTTP base selected by the two node #115 API URL consumers.
/// Sandbox uses the IPv4 address associated with the WebSandbox configuration key.
pub fn api_base_url(chain: ChainName, sandbox_ip: Option<Ipv4Addr>) -> Option<Cow<'static, str>> {
    let fixed = match chain {
        ChainName::Mainnet => ApiUrlKind::Mainnet.base_url(),
        ChainName::Testnet => ApiUrlKind::Testnet.base_url(),
        ChainName::Local => ApiUrlKind::WebSandbox.base_url(),
        ChainName::Sandbox => return sandbox_ip.map(|ip| Cow::Owned(format!("http://{ip}:3001/"))),
    };
    Some(Cow::Borrowed(fixed))
}

/// Resolve chain defaults and check the two offline codecs. The reported
/// dependencies include the common run parser, before any optional services.
pub fn workspace_health(chain: ChainName) -> WorkspaceHealth {
    let api_url = api_base_url(chain, None);
    let (bridge_cid, usdc_cid) = match chain {
        ChainName::Mainnet => (Cid::Bridge2Mainnet.address_hex(), Cid::Usdc2Mainnet.address_hex()),
        ChainName::Testnet | ChainName::Sandbox | ChainName::Local => (
            Cid::Bridge2Testnet.address_hex(),
            Cid::Usdc2Testnet.address_hex(),
        ),
    };

    // Verify the OpenSSL-backed outgoing HTTPS/TLS connector initializes offline (RE-002 #11387).
    #[cfg(target_os = "linux")]
    crate::tls_client::init_default_connector().expect("default OpenSSL native-tls connector");

    // Exercise node115-base time conversion
    let epoch = split_unix_day_seconds(0, 0).expect("unix epoch valid");

    // Exercise bincode-fork varint/config round-trip
    let cfg = bincode_fork::config::standard();
    let encoded = encode_to_vec(115u64, cfg).expect("bincode u64 encode");
    let (decoded, consumed): (u64, usize) =
        bincode_fork::decode_from_slice(&encoded, cfg).expect("bincode u64 decode");
    assert_eq!(decoded, 115u64);
    assert_eq!(consumed, encoded.len());

    // Exercise net-utils LZ4 frame compression + decompression round-trip
    let lz4_frame = compress_prepend_size(b"hyperliquid-node-115-offline-wiring")
        .expect("lz4 encode");
    let lz4_back =
        net_utils::decompress_size_prepended(&lz4_frame, 1024).expect("lz4 decode");
    assert_eq!(lz4_back, b"hyperliquid-node-115-offline-wiring");

    WorkspaceHealth {
        chain: ChainDisplay(chain).to_string(),
        api_url,
        bridge_cid,
        usdc_cid,
        build_mode: BuildMode::Release.as_str(),
        epoch_packed_date: epoch.packed_date,
        bincode_roundtrip_len: consumed,
        linked_subsystems: startup_crates().to_vec(),
    }
}
