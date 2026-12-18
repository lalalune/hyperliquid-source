// SPDX-License-Identifier: MIT
#[derive(De, PartialEq, Eq, PartialOrd, Ord)]
pub struct Token(pub u64);
#[derive(De, Default)]
pub struct Wei(pub u64);
#[derive(De, Default)]
pub struct ScaledVlm(pub u64);
#[derive(De)]
pub struct UserTokenState {
    #[serde(default)]
    pub V: ScaledVlm,
    #[serde(default)]
    pub U: Wei,
    #[serde(default)]
    pub C: Wei,
    #[serde(default)]
    pub r: Wei,
    #[serde(default)]
    pub F: Wei,
    #[serde(default)]
    pub T: Wei,
}
#[derive(De)]
#[serde(rename = "UserState")]
pub struct FeeUserState {
    #[serde(default)]
    pub r: Option<User>,
    #[serde(default)]
    pub F: Option<UserFeeState>,
    #[serde(default)]
    pub m: L1Map<User, u64>,
    #[serde(default)]
    pub l: Option<Date>,
    #[serde(default)]
    pub T: L1Map<Token, UserTokenState>,
}
#[unsafe(no_mangle)]
pub fn pair(bytes: &[u8]) -> Result<(User, FeeUserState), rmp_serde::decode::Error> {
    rmp_serde::from_slice(bytes)
}

#[test]
fn empty_record() {
    let mut start = vec![0x92, 0xd9, 40];
    start.extend_from_slice(b"1234567890123456789012345678901234567890");
    for empty in [0x80, 0x90] {
        let mut wire = start.clone();
        wire.push(empty);
        let (user, state) = pair(&wire).unwrap();
        assert_eq!(user.0 .0 .0[0], 0x12);
        assert!(state.F.is_none() && state.r.is_none() && state.l.is_none());
        assert_eq!(size_of_val(&state), 224);
    }
    assert!(pair(&start).is_err());
}

#[test]
fn invalid_length() {
    for wire in [&[0x90][..], &[0x91, 0xc0], &[0x92, 0xa1, b'a', 0x80]] {
        assert!(pair(wire).is_err());
    }
    let err = pair(&[0x90]).err().unwrap().to_string();
    assert!(err.contains("tuple of size 2"), "{err}");
}

#[test]
fn nested_fee_defaults() {
    let read = |input: &[u8]| rmp_serde::from_slice::<UserFeeState>(input);
    for input in [&[0x80][..], &[0x90], &[0x81, 0xa1, b'x', 0x90]] {
        let state = read(input).unwrap();
        assert_eq!(state.r.0, [0.0; 4]);
        assert_eq!(state.b.0, 0.0);
        assert!(state.t.is_none());
        assert_eq!(state.s, 0.0);
    }
    let named = read(&[0x82, 0xa1, b'b', 3, 0xa1, b's', 5]).unwrap();
    assert_eq!((named.b.0, named.s), (3.0, 5.0));
    let ordered = read(&[0x94, 0x94, 1, 2, 3, 4, 5, 0xc0, 6]).unwrap();
    assert_eq!(ordered.r.0, [1.0, 2.0, 3.0, 4.0]);
    assert_eq!((ordered.b.0, ordered.s), (5.0, 6.0));
}

#[test]
fn nested_fee_errors() {
    for key in *b"rbts" {
        let wire = [0x82, 0xa1, key, 0xc0, 0xa1, key, 0xc0];
        let mut data = wire.to_vec();
        if key == b'r' {
            data.splice(3..4, [0x94, 1, 2, 3, 4]);
        } else if key != b't' {
            data[3] = 1;
        }
        let msg = rmp_serde::from_slice::<UserFeeState>(&data)
            .err()
            .unwrap()
            .to_string();
        assert!(
            msg.contains(&format!("duplicate field `{}`", key as char)),
            "{msg}"
        );
    }
    for data in [&[0x91, 0x93, 1, 2, 3][..], &[0x81, 0xa1, b't', 0x80]] {
        assert!(rmp_serde::from_slice::<UserFeeState>(data).is_err());
    }
}
