// Independent model of the initialized bytes only. The helper is opaque.
fn prepare(
    payload: &[u8; 74],
    chain: u8,
    user: &[u8; 20],
    signer: &[u8; 20],
    context: &[u8; 25],
) -> Result<[u8; 114], u16> {
    if payload[72] != chain {
        return Err(0x93);
    }
    if context[24] & 1 != 0 {
        return Err(0x15);
    }
    if context[16..24] != payload[64..72] {
        return Err(0x60);
    }
    if context[..8] != [0; 8] {
        return Err(0x90);
    }
    let mut record = [0; 114];
    record[..72].copy_from_slice(&payload[..72]);
    record[72..92].copy_from_slice(user);
    record[92..112].copy_from_slice(signer);
    record[112..].copy_from_slice(&payload[72..]);
    Ok(record)
}

fn finish(reply: &[u8; 21], out: &mut [u8; 23]) {
    let status: u16 = if reply[0] == 1 {
        out[8..16].copy_from_slice(&reply[8..16]);
        0x7e
    } else {
        out[2] = 1;
        out[3..].copy_from_slice(&reply[1..]);
        0x1a2
    };
    out[..2].copy_from_slice(&status.to_le_bytes());
}

// Read the mov cx,imm16 operands in the pinned .text without executing it.
fn statuses() -> [u16; 6] {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    [
        0x44f580a, 0x44f5813, 0x44f581e, 0x44f5828, 0x44f586b, 0x44f58cf,
    ]
    .map(|va: usize| {
        let i = va - 0x1000;
        assert_eq!(&elf[i..i + 2], &[0x66, 0xb9]);
        u16::from_le_bytes([elf[i + 2], elf[i + 3]])
    })
}

#[test]
fn precedence_and_record() {
    let codes = statuses();
    let expected = std::array::from_fn::<_, 114, _>(|i| i as u8);
    let mut p = [0; 74];
    p[..72].copy_from_slice(&expected[..72]);
    p[72..].copy_from_slice(&expected[112..]);
    for faults in 0u8..16 {
        let mut ctx = [0; 25];
        ctx[24] = 0xfe | ((faults >> 1) & 1);
        ctx[16..24].copy_from_slice(&p[64..72]);
        ctx[23] ^= (faults & 4) << 5;
        ctx[7] = (faults & 8) << 4;
        let got = prepare(
            &p,
            112 ^ (faults & 1),
            expected[72..92].try_into().unwrap(),
            expected[92..112].try_into().unwrap(),
            &ctx,
        );
        let want = if faults == 0 {
            Ok(expected)
        } else {
            Err(codes[faults.trailing_zeros() as usize])
        };
        assert_eq!(got, want, "fault mask {faults:#x}");
    }
}

#[test]
fn reply_writes() {
    let codes = statuses();
    for tag in [0, 1, 2, 255] {
        let mut reply = std::array::from_fn(|i| i as u8);
        reply[0] = tag;
        let mut out = [0xcc; 23];
        finish(&reply, &mut out);
        let mut expected = [0xcc; 23];
        let code = if tag == 1 {
            expected[8..16].copy_from_slice(&[8, 9, 10, 11, 12, 13, 14, 15]);
            codes[4]
        } else {
            expected[2] = 1;
            for i in 1..=20 {
                expected[i + 2] = i as u8;
            }
            codes[5]
        };
        expected[..2].copy_from_slice(&code.to_le_bytes());
        assert_eq!(out, expected);
    }
}
