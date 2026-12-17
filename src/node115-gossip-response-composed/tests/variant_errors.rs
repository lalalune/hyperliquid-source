use node115_gossip_response_composed::{ComposedError, decode_prefix_with_success};

#[test]
fn parent_diagnostics() {
    for (path, prefix, last, name) in [
        ("outer", &[][..], 2u32, "GossipRpcResponse"),
        ("result", &[0], 1, "core::result::Result<"),
        ("client", &[0, 1], 6, "ClientBlocksError"),
        ("option", &[2], 1, "core::option::Option<"),
    ] {
        let option = path == "option";
        let charge = 9 + 4 * prefix.len() as u64 + if option { 1 } else { 4 };
        for found in [last + 1, if option { 255 } else { u32::MAX }] {
            let mut wire = prefix.to_vec();
            if found == u32::MAX {
                wire.push(252);
                wire.extend(found.to_le_bytes());
            } else {
                wire.push(found as u8);
            }
            wire.extend([0xaa; 5]);
            let out = decode_prefix_with_success(&wire, Some(charge), 9);
            assert_eq!(out.charged, charge);
            assert_eq!(out.remaining, &[0xaa; 5]);
            let Err(ComposedError::Parent(err)) = out.result else {
                panic!("missing parent error for {wire:?}");
            };
            let detail = err.unexpected_variant().unwrap();
            assert_eq!(detail.found, found);
            assert_eq!(detail.allowed, 0..=last);
            assert!(detail.type_name.starts_with(name));
            println!(
                "variant {path} {} {} {} {}",
                detail.found,
                detail.allowed.start(),
                detail.allowed.end(),
                detail.type_name
            );

            let short = decode_prefix_with_success(&wire, Some(charge - 1), 9);
            let Err(ComposedError::Parent(err)) = short.result else {
                panic!("missing limit error");
            };
            assert_eq!(err.unexpected_variant(), None);
            assert_eq!(short.remaining, &wire[prefix.len()..]);
            assert_eq!(short.charged, charge);
        }
    }
}

#[test]
fn invalid_integer_marker_is_not_a_decoded_discriminant() {
    for wire in [&[255][..], &[0, 255], &[0, 1, 255]] {
        let out = decode_prefix_with_success(wire, None, 0);
        let Err(ComposedError::Parent(err)) = out.result else {
            panic!("expected reader failure");
        };
        assert_eq!(err.unexpected_variant(), None);
    }
}
