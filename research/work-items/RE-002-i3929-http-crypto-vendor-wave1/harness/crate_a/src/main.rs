#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box as bb;

fn main() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut acc = 0usize;
    acc += hl_i3929_hcw1_a::exercise_http_headermap(
        http::HeaderValue::from_static("a"),
        http::HeaderValue::from_static("b"),
        bb("x-a"),
        bb("x-b"),
    );
    acc += hl_i3929_hcw1_a::exercise_http_headermap(String::from("a"), String::from("b"), bb("x-a"), bb("x-b"));
    acc += hl_i3929_hcw1_a::exercise_http_headermap(vec![1u8; 4], vec![2u8; 4], bb("x-a"), bb("x-b"));
    acc += hl_i3929_hcw1_a::exercise_http_headermap(bb(1u64), bb(2u64), bb("x-a"), bb("x-b"));
    acc += hl_i3929_hcw1_a::exercise_http_headermap(bb((1u64, 2u64)), bb((3u64, 4u64)), bb("x-a"), bb("x-b"));
    acc += hl_i3929_hcw1_a::exercise_http_headermap(
        Some(http::HeaderValue::from_static("a")),
        None,
        bb("x-a"),
        bb("x-b"),
    );
    acc += hl_i3929_hcw1_a::exercise_http_types(bb("https://example.com/a"), bb("val"));
    acc += hl_i3929_hcw1_a::exercise_bytes(bb(b"0123456789abcdef"));
    acc += hl_i3929_hcw1_a::exercise_httparse(bb(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
    acc += hl_i3929_hcw1_a::exercise_matchit(bb("/exchange/42"));
    if bb(std::env::args().count()) > 10 {
        let addr: std::net::SocketAddr = bb("127.0.0.1:0".parse().unwrap());
        let _ = rt.block_on(hl_i3929_hcw1_a::exercise_hyper_server(addr));
        let _ = rt.block_on(hl_i3929_hcw1_a::exercise_axum(addr));
        acc += rt.block_on(hl_i3929_hcw1_a::exercise_hyper_clients(bb("https://127.0.0.1:1/".parse().unwrap())));
        acc += rt.block_on(hl_i3929_hcw1_a::exercise_jsonrpsee(bb(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_blockNumber\"}",
        )));
        acc += rt.block_on(hl_i3929_hcw1_a::exercise_tls_and_futures(bb("example.com")));
        if let Ok(s) = rt.block_on(tokio::net::TcpStream::connect(addr)) {
            let _ = rt.block_on(hl_i3929_hcw1_a::exercise_hyper_http_conn(s));
        }
        if let Ok(s) = rt.block_on(tokio::net::TcpStream::connect(addr)) {
            acc += rt.block_on(hl_i3929_hcw1_a::exercise_h2_direct(s));
        }
    }
    println!("{}", acc);
}
