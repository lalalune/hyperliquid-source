//! Raw MessagePack configuration keys, node 115. Value decoding lives in the callers.
macro_rules! fields {
    ($module:ident, $($field:ident: $name:literal),+) => {
        pub mod $module {
            use rmp_serde::decode::Error;

            #[derive(Debug, PartialEq, Eq)]
            pub enum Key {
                $($field,)+
                Unknown,
            }

            #[inline(never)]
            fn decode(raw: &[u8]) -> Result<Key, Error> {
                match raw {
                    $($name => Ok(Key::$field),)+
                    _ => Ok(Key::Unknown),
                }
            }

            // The caller has already decoded a length of at most 32 bits.
            pub fn visit(raw: &[u8]) -> Result<Key, Error> {
                if raw.len() > u32::MAX as usize {
                    Ok(Key::Unknown)
                } else {
                    decode(raw)
                }
            }

            #[test]
            fn exact_keys_only() {
                $(
                    let raw = $name;
                    assert_eq!(visit(raw).unwrap(), Key::$field);
                    assert_eq!(visit(&raw[..raw.len()-1]).unwrap(), Key::Unknown);
                    let mut longer = raw.to_vec();
                    longer.push(0);
                    assert_eq!(visit(&longer).unwrap(), Key::Unknown);
                    for i in 0..raw.len() {
                        let mut changed = *raw;
                        changed[i] = 0xff;
                        assert_eq!(visit(&changed).unwrap(), Key::Unknown);
                    }
                )+
                assert_eq!(visit(b"").unwrap(), Key::Unknown);
            }
        }
    };
}

fields!(alert, Multiplier: b"bucket_limit_mult_threshold");
fields!(priority, Enabled: b"enabled", Override: b"ip_to_override_index");
fields!(heartbeat, DryRun: b"dry_run", Jail: b"latency_ema_jail_threshold");
