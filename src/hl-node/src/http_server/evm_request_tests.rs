//! Bodies of `POST /evm` against `RE-012-i11361-evm-request-limits`.

use std::sync::{Arc, RwLock};

use global_constants::ChainName;
use serde::Deserialize;

use super::*;

#[derive(Deserialize)]
struct Vectors {
    texts: Vec<(String, String)>,
    /// Sizes of the replies in a batch, calls made, bytes of the whole reply, and its text if short.
    sizes: Vec<(Vec<usize>, usize, usize, String)>,
    /// Bytes of a string result, bytes of the reply, and its text if short.
    results: Vec<(usize, usize, String)>,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!(
        "../../../../research/work-items/RE-012-i11361-evm-request-limits/vectors.json"
    ))
    .unwrap()
}

#[test]
fn a_body_is_read_as_node115_reads_it() {
    let dir = std::env::temp_dir().join(format!("hl-evm-request-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let engine = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
    let config = HttpServerConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        serve_info: false,
        serve_evm_rpc: true,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    let texts = vectors().texts;
    assert_eq!(texts.len(), 62);
    for (body, expected) in texts {
        let reply = http_post(server.local_addr(), "/evm", &body).unwrap();
        assert_eq!((reply.status_code, reply.body), (200, expected), "{body}");
    }
    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn replies_have_the_limits_of_node115() {
    let Vectors { sizes, results, .. } = vectors();
    for (sizes, calls, length, text) in sizes {
        let mut made = 0;
        let reply = batch_reply(&vec![b"".as_slice(); sizes.len()], |_| {
            made += 1;
            "r".repeat(sizes[made - 1])
        });
        assert_eq!((made, reply.len()), (calls, length), "{sizes:?}");
        assert!(text.is_empty() || reply == text, "{sizes:?}");
    }
    for (count, length, text) in results {
        let result = "r".repeat(count);
        let reply = limited_reply(format!(r#"{{"jsonrpc":"2.0","id":7,"result":"{result}"}}"#), "7");
        assert_eq!(reply.len(), length, "{count}");
        assert!(text.is_empty() || reply == text, "{count}");
    }
}
