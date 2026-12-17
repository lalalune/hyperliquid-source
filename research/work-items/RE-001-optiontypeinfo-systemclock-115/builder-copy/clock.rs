//! MIT. RE-001 #3906. Captureless SystemClock option on x86-64.
//! Hook values are opaque tokens and are never called as native pointers.
use std::mem::{offset_of, size_of};

#[derive(Clone, Copy, Default, PartialEq, Debug)]
#[repr(C)]
struct Member {
    data: [u64; 2],
    manager: u64,
    invoke: u64,
}

#[derive(Default)]
#[repr(C)]
struct OptionInfo {
    offset: u32,
    gap: u32,
    members: [Member; 5],
    kind: u32,
    verification: u32,
    flags: u32,
    tail: u32,
}

impl OptionInfo {
    fn clock(offset: u32, verification: u32, flags: u32, manager: u64, invoke: u64) -> Self {
        let mut members = [Member::default(); 5];
        members[0].manager = manager;
        members[0].invoke = invoke;
        Self {
            offset,
            members,
            kind: 22,
            verification,
            flags: flags | 0x400,
            ..Self::default()
        }
    }

    // Ordinary copy into distinct storage. A manager's clone operation can
    // populate the destination data before the two hook words are installed.
    fn install(&mut self, src: &Self, mut clone: impl FnMut(usize, &mut [u64; 2], &Member)) {
        self.offset = src.offset;
        for (i, (dst, member)) in self.members.iter_mut().zip(&src.members).enumerate() {
            *dst = Member::default();
            if member.manager != 0 {
                clone(i, &mut dst.data, member);
                dst.manager = member.manager;
                dst.invoke = member.invoke;
            }
        }
        self.kind = src.kind;
        self.verification = src.verification;
        self.flags = src.flags;
    }
}

fn main() {
    assert_eq!(size_of::<Member>(), 0x20);
    assert_eq!(offset_of!(Member, manager), 0x10);
    assert_eq!(offset_of!(Member, invoke), 0x18);
    assert_eq!(offset_of!(OptionInfo, members), 8);
    assert_eq!(offset_of!(OptionInfo, flags), 0xb0);
    assert_eq!(size_of::<OptionInfo>(), 0xb8);
    for flags in [0, 2, 0x400, 0x2000, 0x2400, u32::MAX] {
        let source = OptionInfo::clock(0, 1, flags, 1, 2);
        let mut output = OptionInfo {
            gap: 21,
            tail: 9,
            ..OptionInfo::default()
        };
        let mut calls = Vec::new();
        output.install(&source, |i, _, _| calls.push(i));
        assert_eq!(calls, [0]);
        assert_eq!(output.members, source.members);
        assert_eq!((output.gap, output.tail), (21, 9));
        print!(
            "{flags:08x} {:08x} {} {} {:08x} ",
            output.offset, output.kind, output.verification, output.flags
        );
        for member in &output.members {
            print!(
                "{}{}",
                u8::from(member.manager != 0),
                u8::from(member.invoke != 0)
            );
        }
        println!();
    }

    // Five conditional loads. Dormant invokers alone cannot cause a copy.
    for mask in 0..32u32 {
        let mut source = OptionInfo::default();
        for (i, slot) in source.members.iter_mut().enumerate() {
            slot.manager = u64::from((mask >> i) & 1);
            slot.invoke = i as u64 + 1;
        }
        let mut result = OptionInfo::default();
        let mut called = Vec::new();
        result.install(&source, |i, _, _| called.push(i));
        assert_eq!(
            called,
            (0..5).filter(|i| mask & (1 << i) != 0).collect::<Vec<_>>()
        );
        for (i, slot) in result.members.iter().enumerate() {
            assert_eq!(slot.invoke != 0, mask & (1 << i) != 0);
        }
    }
}
