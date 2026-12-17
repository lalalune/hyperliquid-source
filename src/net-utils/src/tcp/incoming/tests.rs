use super::*;
use crate::tcp::Direction;
use std::{
    cell::Cell,
    future::{pending, poll_fn, ready},
    net::{Ipv4Addr, Ipv6Addr},
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
};
use tokio::{io::AsyncWriteExt, net::TcpStream};

#[derive(Debug)]
struct Resource(Arc<AtomicBool>);

impl Drop for Resource {
    fn drop(&mut self) {
        assert!(!self.0.swap(true, Ordering::SeqCst));
    }
}

impl std::fmt::Display for Resource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("accept failed")
    }
}

impl std::error::Error for Resource {}

#[test]
fn ipv6_releases_socket_before_delaying_including_mapped_v4() {
    for ip in [Ipv6Addr::LOCALHOST, Ipv4Addr::LOCALHOST.to_ipv6_mapped()] {
        let closed = Arc::new(AtomicBool::new(false));
        let mut attempts = 0;
        let mut f = pin!(accept_loop(
            || {
                attempts += 1;
                assert_eq!(attempts, 1);
                let Err(error) = attach(Resource(closed.clone()), (ip, 1234).into(), 4002) else {
                    panic!("accepted IPv6");
                };
                assert_eq!(error.to_string(), "ip not v4");
                ready(Err::<(), _>(error))
            },
            |seconds| {
                assert_eq!(seconds, 1.0);
                assert!(closed.load(Ordering::SeqCst));
                pending()
            }
        ));
        for _ in 0..2 {
            assert!(
                f.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
    }
}

#[test]
fn pending_then_error_keeps_error_through_wait_and_releases_before_retry() {
    let attempts = Cell::new(0);
    let waits = Cell::new(0);
    let dropped = Arc::new(AtomicBool::new(false));
    let mut f = pin!(accept_loop(
        || {
            let attempt = attempts.get();
            attempts.set(attempt + 1);
            let mut pending = attempt == 0;
            let dropped = dropped.clone();
            poll_fn(move |_| {
                if std::mem::take(&mut pending) {
                    Poll::Pending
                } else if attempt == 0 {
                    Poll::Ready(Err(Resource(dropped.clone()).into()))
                } else {
                    assert!(dropped.load(Ordering::SeqCst));
                    Poll::Ready(Ok(42))
                }
            })
        },
        |seconds| {
            assert_eq!(seconds, 1.0);
            waits.set(waits.get() + 1);
            let mut first = true;
            poll_fn(move |_| {
                if std::mem::take(&mut first) {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
        }
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(f.as_mut().poll(&mut cx).is_pending());
    assert_eq!((attempts.get(), waits.get()), (1, 0));
    assert!(f.as_mut().poll(&mut cx).is_pending());
    assert!(!dropped.load(Ordering::SeqCst));
    assert_eq!((attempts.get(), waits.get()), (1, 1));
    assert_eq!(f.as_mut().poll(&mut cx), Poll::Ready(42));
    assert_eq!((attempts.get(), waits.get()), (2, 1));
}

#[test]
fn cancelling_delay_releases_error_once() {
    let dropped = Arc::new(AtomicBool::new(false));
    {
        let mut f = pin!(accept_loop(
            || ready(Err::<(), _>(Resource(dropped.clone()).into())),
            |_| pending()
        ));
        assert!(
            f.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(!dropped.load(Ordering::SeqCst));
    }
    assert!(dropped.load(Ordering::SeqCst));
}

#[test]
fn cancelled_accept_then_ipv4_preserves_peer_and_requested_port() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let listener = Listener::bind((Ipv4Addr::LOCALHOST, 0).into()).await;
            let dest = listener.local_addr().unwrap();
            assert_ne!(dest.port(), 0);
            {
                let mut pending = pin!(listener.accept());
                assert!(
                    pending
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
            }
            let mut peer = TcpStream::connect(dest).await.unwrap();
            let (mut stream, remote) = listener.accept().await;
            assert_eq!(remote, peer.local_addr().unwrap());
            assert_eq!(stream.peer_addr().unwrap(), remote);
            let same = Stream::new((), Ipv4Addr::LOCALHOST, 0);
            let different = Stream::new((), Ipv4Addr::LOCALHOST, dest.port());
            let before = same.totals(Direction::In).requested;
            let other = different.totals(Direction::In).requested;
            peer.write_all(&[0, 0, 0, 3, 0, 1, 2, 3]).await.unwrap();
            assert_eq!(stream.read_frame(3, false).await.unwrap(), [1, 2, 3]);
            assert_eq!(same.totals(Direction::In).requested, before + 8);
            assert_eq!(different.totals(Direction::In).requested, other);
        });
}
