//! RE-012 #115 checked gossip stream at 0x2ad14ac, decoder 0x2ce1590.
use bincode_fork::{DecodeError, decode_from_slice, encode_to_vec, standard};
use net_utils::{
    FramedTcpStream,
    gossip::{BroadcastGroup, TcpGreeting, TcpId},
};
use node_runtime::{
    Chain, ConnectionRegistry, ConnectionRejectReason, FirewallIps, GossipListener,
    GossipPeerPolicy, PeerRejectReason,
};
use std::{
    io::Write,
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::{Duration, Instant},
};

fn greeting(send_abci: bool, broadcast_group: BroadcastGroup) -> TcpGreeting {
    TcpGreeting {
        send_abci,
        broadcast_group,
        id: TcpId::Live,
    }
}

#[test]
fn four_prefixes_and_the_u32_tag_budget() {
    for (send_abci, group, bytes) in [
        (false, BroadcastGroup::Default, [0, 0, 0]),
        (false, BroadcastGroup::SplitClientBlocks, [0, 1, 0]),
        (true, BroadcastGroup::Default, [1, 0, 0]),
        (true, BroadcastGroup::SplitClientBlocks, [1, 1, 0]),
    ] {
        let expected = greeting(send_abci, group);
        assert_eq!(encode_to_vec(expected, standard()).unwrap(), bytes);
        for limit in 0..9 {
            assert_eq!(
                decode_from_slice::<TcpGreeting>(&bytes, standard().with_limit_bytes(limit)),
                Err(DecodeError::LimitExceeded)
            );
        }
        let mut padded = bytes.to_vec();
        padded.push(0xff);
        assert_eq!(
            decode_from_slice::<TcpGreeting>(&padded, standard().with_limit_bytes(9)).unwrap(),
            (expected, 3)
        );
        for len in 0..3 {
            assert_eq!(
                decode_from_slice::<TcpGreeting>(&bytes[..len], standard()),
                Err(DecodeError::UnexpectedEnd { additional: 1 })
            );
        }
    }
    // 0xfb and 0xfc are the accepted little-endian u16 and u32 forms.
    let long = [1, 0xfb, 1, 0, 0xfc, 0, 0, 0, 0];
    assert_eq!(
        decode_from_slice::<TcpGreeting>(&long, standard()).unwrap(),
        (greeting(true, BroadcastGroup::SplitClientBlocks), 9)
    );
}

#[test]
fn errors_preserve_field_names_and_decode_order() {
    assert_eq!(
        decode_from_slice::<TcpGreeting>(&[2, 2, 1], standard()),
        Err(DecodeError::InvalidBooleanValue(2))
    );
    for (wire, ty, tag) in [
        (&[0, 2, 1][..], "BroadcastGroup", 2),
        (&[1, 1, 1][..], "TcpId", 1),
        (&[0, 0, 0xfb, 0xff, 0xff][..], "TcpId", 65535),
    ] {
        let err = decode_from_slice::<TcpGreeting>(wire, standard()).unwrap_err();
        assert!(
            matches!(err, DecodeError::UnexpectedVariant{type_name,found,..}
                         if type_name == ty && found == tag)
        );
    }
    assert_eq!(
        format!("{:?}", greeting(true, BroadcastGroup::SplitClientBlocks)),
        "TcpGreeting { send_abci: true, broadcast_group: SplitClientBlocks, id: Live }"
    );
}

// Supply the five-byte frame header directly. The over-limit case deliberately
// sends no body so that the length check must precede a payload read.
fn receive(
    reg: &mut ConnectionRegistry,
    len: u32,
    wire: &[u8],
    verified: bool,
    eligible: bool,
) -> Result<TcpGreeting, ConnectionRejectReason> {
    let policy = if eligible {
        GossipPeerPolicy::Any
    } else {
        GossipPeerPolicy::Restricted {
            chain: Chain::Mainnet,
            firewall_validators: &FirewallIps::default(),
            sentries: &Default::default(),
        }
    };
    receive_on(
        GossipListener::WithRegistry {
            connections: reg,
            policy,
        },
        len,
        wire,
        |_| verified,
    )
}

fn receive_on(
    admission: GossipListener<'_>,
    len: u32,
    wire: &[u8],
    verify_peer: impl FnOnce(Ipv4Addr) -> bool,
) -> Result<TcpGreeting, ConnectionRejectReason> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (socket, _) = listener.accept().unwrap();
    let mut stream = FramedTcpStream::new(socket, 2048, 2048).unwrap();
    client.write_all(&len.to_be_bytes()).unwrap();
    client.write_all(&[0]).unwrap();
    client.write_all(wire).unwrap();
    drop(client);
    admission.admit_gossip_stream(&mut stream, verify_peer, Instant::now())
}

#[test]
fn checked_stream_reads_before_quorum_and_only_state_needs_quorum() {
    use ConnectionRejectReason::*;
    let mut reg = ConnectionRegistry::new(false, Duration::from_secs(60));
    for (len, wire) in [
        (1001, &[][..]),
        (3, &[0, 1][..]),
        (3, &[0, 2, 0][..]),
        (3, &[0, 1, 1][..]),
    ] {
        assert_eq!(
            receive(&mut reg, len, wire, true, true),
            Err(CouldNotReadGreeting)
        );
    }
    assert_eq!(
        receive(&mut reg, 3, &[1, 1, 0], false, false),
        Err(NoQuorumYet)
    );
    assert_eq!(
        receive(&mut reg, 3, &[0, 1, 0], false, false),
        Err(FailedToVerifyPeer)
    );
    assert_eq!(
        receive(&mut reg, 3, &[0, 1, 0], true, false),
        Err(PeerLimit(PeerRejectReason::NotValidatorOrSentry))
    );
    assert!(reg.is_empty());
    let mut exact = [0u8; 1000];
    exact[1] = 1;
    assert_eq!(
        receive(&mut reg, 1000, &exact, true, true),
        Ok(greeting(false, BroadcastGroup::SplitClientBlocks))
    );
    assert_eq!(
        receive(&mut reg, 3, &[0, 0, 0], true, true),
        Ok(greeting(false, BroadcastGroup::Default))
    );
    assert_eq!(reg.len(), 1);
    assert_eq!(
        receive(&mut reg, 3, &[0, 0, 0], true, true),
        Err(PeerAlreadyConnected)
    );
    assert!(reg.disconnect(Ipv4Addr::LOCALHOST));
    assert!(reg.is_connected(Ipv4Addr::LOCALHOST));
    reg.set_quorum(true);
    assert_eq!(
        receive(&mut reg, 3, &[1, 0, 0], true, true),
        Ok(greeting(true, BroadcastGroup::Default))
    );
}

#[test]
fn first_flag_alone_charges_the_state_budget() {
    let mut reg = ConnectionRegistry::new(true, Duration::from_secs(60));
    // Place an existing request beyond the system clock. A backwards tick
    // does not reset the guard, so a bucket boundary cannot flake this test.
    assert_eq!(
        reg.maybe_reject_peer_reason(Ipv4Addr::LOCALHOST, GossipPeerPolicy::Any, Some(u64::MAX)),
        None
    );
    assert_eq!(
        receive(&mut reg, 3, &[1, 0, 0], true, true),
        Err(ConnectionRejectReason::PeerLimit(
            PeerRejectReason::AbciStateRateLimited
        ))
    );
    assert_eq!(
        receive(&mut reg, 3, &[0, 1, 0], true, true),
        Ok(greeting(false, BroadcastGroup::SplitClientBlocks))
    );
}

#[test]
fn no_registry_still_requires_a_well_formed_greeting() {
    use GossipListener::WithoutRegistry;
    let unexpected = |_| panic!("verification reached without registration state");
    assert_eq!(
        receive_on(WithoutRegistry, 3, &[1, 2, 0], unexpected),
        Err(ConnectionRejectReason::CouldNotReadGreeting)
    );
    for _ in 0..3 {
        assert_eq!(
            receive_on(WithoutRegistry, 3, &[1, 1, 0], unexpected),
            Ok(greeting(true, BroadcastGroup::SplitClientBlocks))
        );
    }
}

#[test]
fn restricted_listener_resolves_both_roles_after_verification() {
    use ConnectionRejectReason::*;
    use std::collections::BTreeSet;
    let peer = Ipv4Addr::LOCALHOST;
    for chain in [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet] {
        for validator in [false, true] {
            for sentry in [false, true] {
                let validators = FirewallIps::new(validator.then_some(peer));
                let sentries = BTreeSet::from([if sentry {
                    peer
                } else {
                    Ipv4Addr::new(192, 0, 2, 1)
                }]);
                let policy = GossipPeerPolicy::Restricted {
                    chain,
                    firewall_validators: &validators,
                    sentries: &sentries,
                };
                let mut reg = ConnectionRegistry::new(false, Duration::from_secs(60));
                let mut check = |wire: &[u8], verify: fn(Ipv4Addr) -> bool| {
                    receive_on(
                        GossipListener::WithRegistry {
                            connections: &mut reg,
                            policy,
                        },
                        3,
                        wire,
                        verify,
                    )
                };
                assert_eq!(
                    check(&[1, 0, 0], |_| panic!("verification before quorum")),
                    Err(NoQuorumYet)
                );
                assert_eq!(check(&[0, 0, 0], |_| false), Err(FailedToVerifyPeer));
                let outcome = check(&[0, 0, 0], |ip| ip == Ipv4Addr::LOCALHOST);
                if validator || sentry || chain == Chain::Testnet {
                    assert_eq!(outcome, Ok(greeting(false, BroadcastGroup::Default)));
                    assert!(reg.disconnect(peer));
                } else {
                    assert_eq!(
                        outcome,
                        Err(PeerLimit(PeerRejectReason::NotValidatorOrSentry))
                    );
                }
                assert!(reg.is_empty());
            }
        }
    }
}

#[test]
fn two_claims_use_one_peer_row_and_last_release_removes_it() {
    let mut reg = ConnectionRegistry::new(true, Duration::from_secs(60));
    let now = Instant::now();
    let peer = Ipv4Addr::LOCALHOST;
    for n in 1..=6 {
        reg.admit_connection(Ipv4Addr::new(192, 0, 2, n), true, true, Duration::ZERO, now)
            .unwrap();
    }
    for _ in 0..2 {
        receive(&mut reg, 3, &[0, 0, 0], true, true).unwrap();
    }
    assert_eq!(reg.len(), 7);
    assert_eq!(
        receive(&mut reg, 3, &[0, 0, 0], true, true),
        Err(ConnectionRejectReason::PeerAlreadyConnected)
    );
    let eighth = Ipv4Addr::new(192, 0, 2, 7);
    reg.admit_connection(eighth, true, true, Duration::ZERO, now)
        .unwrap();
    assert_eq!(
        receive(&mut reg, 3, &[0, 0, 0], true, true),
        Err(ConnectionRejectReason::PeerLimit(
            PeerRejectReason::MaxPeersReached
        ))
    );
    assert!(reg.disconnect(peer));
    assert_eq!(reg.len(), 8);
    assert!(reg.disconnect(peer));
    assert_eq!(reg.len(), 7);
    assert!(!reg.disconnect(peer));
}
