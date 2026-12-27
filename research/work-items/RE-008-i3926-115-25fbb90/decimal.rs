// RE-008, tags 40 and 41. Model only the decimal suffix of the scratch buffer.
#![no_std]

const fn pair(buf: &mut [u8; 20], at: usize, n: u64) {
    buf[at] = b'0' + (n / 10) as u8;
    buf[at + 1] = b'0' + (n % 10) as u8;
}

pub const fn decimal(mut n: u64, buf: &mut [u8; 20]) -> usize {
    let mut start = buf.len();
    while n >= 10_000 {
        let quotient = ((n as u128 * 0x346dc5d63886594b) >> 75) as u64;
        let group = n - quotient * 10_000;
        let high = ((group >> 2) * 0x147b) >> 17;
        start -= 4;
        pair(buf, start, high);
        pair(buf, start + 2, group - high * 100);
        n = quotient;
    }
    if n >= 100 {
        let high = ((n >> 2) * 0x147b) >> 17;
        start -= 2;
        pair(buf, start, n - high * 100);
        n = high;
    }
    if n < 10 {
        start -= 1;
        buf[start] = b'0' + n as u8;
    } else {
        start -= 2;
        pair(buf, start, n);
    }
    start
}

const fn check(mut n: u64) {
    let mut buf = [0xff; 20];
    let start = decimal(n, &mut buf);
    let mut cursor = buf.len();
    loop {
        cursor -= 1;
        assert!(buf[cursor] == b'0' + (n % 10) as u8);
        n /= 10;
        if n == 0 {
            break;
        }
    }
    assert!(cursor == start);
    assert!(start == 0 || buf[start - 1] == 0xff);
}

const _: () = {
    let mut p = 1u64;
    loop {
        check(p - 1);
        check(p);
        check(p + 1);
        if p > u64::MAX / 10 {
            break;
        }
        p *= 10;
    }
    check(u64::MAX);
    check(u64::MAX - u64::MAX % 10_000);
};
