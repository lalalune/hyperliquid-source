//! Replay the actual NV producer and blocking receiver's pair order.
use super::*;
use node_runtime::peer_sync::{NvInput, NvStream, ReplayInbox};
use std::collections::VecDeque;

const QUEUE: &str =
    include_str!("../../../../research/work-items/RE-012-node115-gossip-replay-inbox/inbox.jsonl");

#[test]
fn mixed_inputs_drain_before_closure_and_unread_owners_are_released() {
    let mut counts = (0, 0, 0);
    let template = client(&Source(0, 100, 0, vec![]), 0);
    for line in QUEUE.lines() {
        let (ops, pending, _trace): (String, Vec<Option<usize>>, String) =
            serde_json::from_str(line).unwrap();
        let (sender, rx) = ReplayInbox::channel();
        let mut inbox = Some(rx);
        let mut senders = Some([sender.clone(), sender]);
        let mut expected = VecDeque::new();
        let mut owners = Vec::new();
        let mut i = 0u64;
        assert_eq!(pending.len(), ops.len());
        for (op, want) in ops.bytes().zip(pending) {
            match op {
                b't' | b'b' => {
                    let tx = &senders.as_ref().unwrap()[i as usize % 2];
                    assert_eq!(tx.is_closed(), inbox.is_none());
                    let sent = if op == b't' {
                        let msg = SharedStreamMsg::from_bytes(i.to_le_bytes().to_vec());
                        let sent = tx.send_tx(msg.clone());
                        assert_eq!(msg.strong_count(), 1 + usize::from(sent));
                        owners.push(msg);
                        sent
                    } else {
                        let mut row = template.clone();
                        row.block.header.address[..8].copy_from_slice(&i.to_le_bytes());
                        tx.send(row)
                    };
                    assert_eq!(sent, inbox.is_some());
                    if sent {
                        expected.push_back((op, i));
                    }
                    i += 1;
                    counts.1 += 1;
                }
                b'r' => {
                    let (kind, id) = expected.pop_front().unwrap();
                    match inbox.as_mut().unwrap().blocking_recv().unwrap() {
                        ReplayInput::Tx(msg) => {
                            assert_eq!(kind, b't');
                            assert_eq!(msg.as_bytes(), id.to_le_bytes());
                        }
                        ReplayInput::Block(row) => {
                            assert_eq!(kind, b'b');
                            assert_eq!(row.block.header.address[..8], id.to_le_bytes());
                        }
                    }
                    counts.2 += 1;
                }
                b's' => drop(senders.take().unwrap()),
                b'n' => assert!(inbox.as_mut().unwrap().blocking_recv().is_none()),
                b'c' => drop(inbox.take().unwrap()),
                _ => panic!(),
            }
            assert_eq!(inbox.as_ref().map(ReplayInbox::pending), want);
        }
        assert!(owners.iter().all(|msg| msg.strong_count() == 1));
        counts.0 += 1;
    }
    assert_eq!(counts, (108, 12329, 10507));
}

#[test]
fn worker_exits_on_disconnect_or_parent_failure_and_releases_later_items() {
    for mismatch in [false, true] {
        let (tx, inbox) = ReplayInbox::channel();
        let tail = SharedStreamMsg::from_bytes(vec![8]);
        let mut stream = NvStream::new(100);
        let mut session = stream.start_session([11, 23]);
        assert!(matches!(
            session.accept(ReplayPayload::Tx(vec![7]), |msg| tx.send_tx(msg)),
            Ok(NvInput::Transaction { sent: true, .. })
        ));
        assert!(tx.send(client(&Source(0, 100, 0, vec![]), 0)));
        if mismatch {
            assert!(tx.send(client(&Source(0, 102, 0, vec![]), 1)));
        }
        assert!(tx.send_tx(tail.clone()));
        let survivor = mismatch.then(|| tx.clone());
        drop(tx);
        let mut worker = ReplayWorker::new(100, false);
        let mut rpc = GossipRpc::default();
        let mut relay = ReplayConnections::default();
        relay.register(0, Ipv4Addr::LOCALHOST, BroadcastGroup::Default, 3);
        relay.register(1, Ipv4Addr::LOCALHOST, BroadcastGroup::SplitClientBlocks, 3);
        let expected = Expected {
            trace: String::new(),
            cursor: None,
            mismatch: None,
            cache: None,
            block: None,
            replica: None,
            archive: None,
            wait: None,
        };
        let mut driver = Driver {
            relay: &mut relay,
            responses: Weak::new(),
            height: 0,
            index: 0,
            expected: &expected,
            closed: false,
            pause: false,
            trace: String::new(),
        };
        let result = worker.run(inbox, &mut rpc, &mut driver);
        if let Some(tx) = survivor {
            assert_eq!(
                result,
                Err(ReplayWorkerError::Parent {
                    expected: 101,
                    observed: 102
                })
            );
            assert!(tx.is_closed());
            assert!(!tx.send_tx(tail.clone()));
            assert_eq!(driver.trace, "101");
        } else {
            assert_eq!(result, Ok(()));
            assert_eq!(driver.trace, "1011");
        }
        assert_eq!(worker.expected_parent(), 101);
        assert_eq!(worker.last_converted_round(), 100);
        assert_eq!(tail.strong_count(), 1);
    }
}

#[test]
fn receiver_waits_for_an_item_or_the_last_sender() {
    for send in [false, true] {
        let (tx, mut inbox) = ReplayInbox::channel();
        let other = tx.clone();
        drop(tx);
        let ready = std::sync::Arc::new(std::sync::Barrier::new(2));
        let gate = ready.clone();
        let handle = std::thread::spawn(move || {
            gate.wait();
            let first = inbox.blocking_recv();
            assert!(inbox.blocking_recv().is_none());
            assert_eq!(inbox.pending(), 0);
            first
        });
        ready.wait();
        if send {
            assert!(other.send_tx(SharedStreamMsg::from_bytes(vec![7])));
        }
        drop(other);
        match handle.join().unwrap() {
            Some(ReplayInput::Tx(msg)) if send => assert_eq!(msg.as_bytes(), [7]),
            None if !send => {}
            _ => panic!(),
        }
    }
}
