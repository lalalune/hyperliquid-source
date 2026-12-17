#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box as bb;
use std::sync::Arc;

fn main() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut acc = 0usize;
    acc += hl_i3929_hcw1_b::ex_headermap(
        http::HeaderValue::from_static("a"),
        http::HeaderValue::from_static("b"),
        bb("x-a"),
        bb("x-b"),
    );
    acc += hl_i3929_hcw1_b::ex_headermap(String::from("a"), String::from("b"), bb("x-a"), bb("x-b"));
    acc += hl_i3929_hcw1_b::ex_headermap(vec![1u8; 4], vec![2u8; 4], bb("x-a"), bb("x-b"));
    acc += hl_i3929_hcw1_b::ex_headermap(bb(1u64), bb(2u64), bb("x-a"), bb("x-b"));
    acc += hl_i3929_hcw1_b::ex_headermap(bb((1u64, 2u64)), bb((3u64, 4u64)), bb("x-a"), bb("x-b"));
    acc += hl_i3929_hcw1_b::ex_headermap(
        Some(http::HeaderValue::from_static("a")),
        None,
        bb("x-a"),
        bb("x-b"),
    );
    acc += hl_i3929_hcw1_b::ex_matchit_all(bb("/exchange/1"), bb(1usize), bb(2usize), bb(3usize));
    acc += hl_i3929_hcw1_b::ex_matchit_all(bb("/info"), bb(1u64), bb(2u64), bb(3u64));
    acc += hl_i3929_hcw1_b::ex_matchit_all(bb("/info"), String::from("a"), String::from("b"), String::from("c"));
    acc += hl_i3929_hcw1_b::ex_matchit_all(
        bb("/info"),
        hl_i3929_hcw1_b::Ctx2(1, 2),
        hl_i3929_hcw1_b::Ctx2(3, 4),
        hl_i3929_hcw1_b::Ctx2(5, 6),
    );
    acc += hl_i3929_hcw1_b::ex_bytes_httparse(bb(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
    if bb(std::env::args().count()) > 10 {
        let raw = bb("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"m_u64\",\"params\":[1]}");
        acc += rt.block_on(hl_i3929_hcw1_b::ex_rpc_module((), raw));
        acc += rt.block_on(hl_i3929_hcw1_b::ex_rpc_module(hl_i3929_hcw1_b::Ctx1(1), raw));
        acc += rt.block_on(hl_i3929_hcw1_b::ex_rpc_module(hl_i3929_hcw1_b::Ctx2(1, 2), raw));
        acc += rt.block_on(hl_i3929_hcw1_b::ex_rpc_module(hl_i3929_hcw1_b::Ctx4([1; 4]), raw));
        acc += rt.block_on(hl_i3929_hcw1_b::ex_rpc_module(
            Arc::new(hl_i3929_hcw1_b::CtxStr(String::new(), 1)),
            raw,
        ));
        let addr: std::net::SocketAddr = bb("127.0.0.1:0".parse().unwrap());
        let _ = rt.block_on(hl_i3929_hcw1_b::ex_axum_routers(addr));
        acc += rt.block_on(hl_i3929_hcw1_b::ex_h2_tls_openssl(bb("example.com")));
        if let Ok(s) = rt.block_on(tokio::net::TcpStream::connect(addr)) {
            acc += rt.block_on(hl_i3929_hcw1_b::ex_hyper_all(
                addr,
                bb("https://127.0.0.1:1/".parse().unwrap()),
                s,
            ));
        }
    }
    println!("{}", acc);
}
