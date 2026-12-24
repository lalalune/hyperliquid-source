//! MessagePack bytes of `open_order_tracker.user_to_data`, as node #115's
//! field writer 0x4158510 produces them.
//!
//! The field is a list with one `[address, user]` pair per user row, in row
//! order. The address is the text `0x` plus 40 lower-case hex digits. A user
//! has the fields `e` (the aggregate, left out when zero) and `a` (left out
//! when the user has no asset rows); `a` is a list of `[asset, row]` pairs in
//! row order. A row has the fields `n` (bid and ask value), `s` (bid and ask
//! lots), `P` (the signed size, left out when zero), `p` (price) and `l`
//! (leverage). Writer byte `+0x1b` selects maps with one-letter field names;
//! otherwise the fields are a list. Integers take the shortest MessagePack
//! form.
use crate::{Row, User, Users};
use alloc::vec::Vec;

fn unsigned(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=0x7f => out.push(value as u8),
        0x80..=0xff => out.extend([0xcc, value as u8]),
        0x100..=0xffff => {
            out.push(0xcd);
            out.extend((value as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xce);
            out.extend((value as u32).to_be_bytes());
        }
        _ => {
            out.push(0xcf);
            out.extend(value.to_be_bytes());
        }
    }
}

fn signed(out: &mut Vec<u8>, value: i64) {
    match value {
        0.. => unsigned(out, value as u64),
        -32..=-1 => out.push(value as u8),
        -0x80..=-33 => out.extend([0xd0, value as u8]),
        -0x8000..=-0x81 => {
            out.push(0xd1);
            out.extend((value as i16).to_be_bytes());
        }
        -0x8000_0000..=-0x8001 => {
            out.push(0xd2);
            out.extend((value as i32).to_be_bytes());
        }
        _ => {
            out.push(0xd3);
            out.extend(value.to_be_bytes());
        }
    }
}

fn list(out: &mut Vec<u8>, len: usize) {
    match len {
        0..=15 => out.push(0x90 | len as u8),
        16..=0xffff => {
            out.push(0xdc);
            out.extend((len as u16).to_be_bytes());
        }
        _ => {
            out.push(0xdd);
            out.extend((len as u32).to_be_bytes());
        }
    }
}

/// Opens a struct of `fields` fields. No struct here has more than five.
fn fields(out: &mut Vec<u8>, named: bool, fields: u8) {
    out.push(if named { 0x80 } else { 0x90 } | fields);
}

fn name(out: &mut Vec<u8>, named: bool, letter: u8) {
    if named {
        out.extend([0xa1, letter]);
    }
}

/// A field name of up to 31 bytes.
fn text(out: &mut Vec<u8>, named: bool, text: &[u8]) {
    if named {
        out.push(0xa0 | text.len() as u8);
        out.extend(text);
    }
}

fn pair(out: &mut Vec<u8>, values: [u64; 2]) {
    out.push(0x92);
    unsigned(out, values[0]);
    unsigned(out, values[1]);
}

fn row(out: &mut Vec<u8>, named: bool, row: &Row) {
    fields(out, named, 4 + u8::from(row.size != 0));
    name(out, named, b'n');
    pair(out, row.side_values);
    name(out, named, b's');
    pair(out, row.side_quantities);
    if row.size != 0 {
        name(out, named, b'P');
        signed(out, row.size);
    }
    name(out, named, b'p');
    unsigned(out, row.price);
    name(out, named, b'l');
    unsigned(out, u64::from(row.leverage));
}

fn user(out: &mut Vec<u8>, named: bool, user: &User) {
    fields(
        out,
        named,
        u8::from(user.aggregate != 0) + u8::from(!user.assets.is_empty()),
    );
    if user.aggregate != 0 {
        name(out, named, b'e');
        unsigned(out, user.aggregate);
    }
    if !user.assets.is_empty() {
        name(out, named, b'a');
        list(out, user.assets.len());
        for (asset, state) in user.assets.rows() {
            out.push(0x92);
            unsigned(out, *asset);
            row(out, named, state);
        }
    }
}

/// Appends the field's bytes for `users` to `out`.
pub fn write_user_to_data(users: &Users, named: bool, out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    list(out, users.len());
    for (address, state) in users.rows() {
        out.extend([0x92, 0xd9, 42, b'0', b'x']);
        for byte in address {
            out.extend([HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 15)]]);
        }
        user(out, named, state);
    }
}

/// Appends the `open_order_tracker` field of `user_states`, as the window
/// 0x448161a..0x44816ba of node #115's Clearinghouse writer 0x4481380 does.
///
/// The value is a struct with the one field `user_to_data`. It is written
/// when there are no users too. With names the field name comes first and
/// the struct is a one-entry map; otherwise it is a one-item list.
pub fn write_open_order_tracker(users: &Users, named: bool, out: &mut Vec<u8>) {
    text(out, named, b"open_order_tracker");
    fields(out, named, 1);
    text(out, named, b"user_to_data");
    write_user_to_data(users, named, out);
}
