#![cfg(feature = "async-tcp")]

use net_utils::tcp::incoming::Listener;
use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddrV4},
    pin::pin,
    task::{Context, Waker},
};

#[test]
fn first_bind_poll_initializes_arguments_before_opening_the_socket() {
    // Isolate the process-global cache. This argument is rejected by the
    // initializer at 0x1568de0. There is deliberately no runtime in the child.
    const BAD_ARGUMENT: &str = "/fixture/cham/";
    if !std::env::args().any(|arg| arg == BAD_ARGUMENT) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg(std::thread::current().name().unwrap())
            .arg(BAD_ARGUMENT)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into();
    let future = Listener::bind(address);
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut cx = Context::from_waker(Waker::noop());
        let _ = pin!(future).as_mut().poll(&mut cx);
    }))
    .unwrap_err();
    let message = failure
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| failure.downcast_ref::<String>().map(String::as_str))
        .unwrap();
    assert!(message.contains("arg.ends_with"), "{message}");
}
