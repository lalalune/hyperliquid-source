use serde::{Serialize, Serializer};
use std::hint::black_box;
struct Address([u8; 20]);
impl Serialize for Address {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum SubDeployerVariant {
    RegisterAndAssociateNamedOutcomeFromTemplate,
    RegisterQuestionFromTemplate,
    RegisterStandaloneOutcomeFromTemplate,
    SettleOutcome,
    SettleQuestion,
}
#[derive(Serialize)]
struct SetSubDeployerInput {
    variant: SubDeployerVariant,
    user: Address,
    allowed: bool,
}
type Owned = rmp_serde::Serializer<Vec<u8>>;
#[derive(Default)]
struct Buffer(Vec<u8>);
impl std::io::Write for Buffer {
    #[inline]
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.write_all(b)?;
        Ok(b.len())
    }
    #[inline]
    fn write_all(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.0
            .try_reserve(b.len())
            .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        self.0.extend_from_slice(b);
        Ok(())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
type Borrowed<'a> = rmp_serde::Serializer<&'a mut Buffer>;
fn main() {
    black_box(SetSubDeployerInput::serialize::<&mut Owned> as *const ());
    black_box(SetSubDeployerInput::serialize::<&mut Borrowed> as *const ());
    black_box(SubDeployerVariant::serialize::<&mut Owned> as *const ());
    black_box(SubDeployerVariant::serialize::<&mut Borrowed> as *const ());
}

#[test]
fn check_rows() {
    use SubDeployerVariant::*;
    assert_eq!(std::mem::size_of::<SetSubDeployerInput>(), 22);
    assert_eq!(std::mem::offset_of!(SetSubDeployerInput, allowed), 0);
    assert_eq!(std::mem::offset_of!(SetSubDeployerInput, variant), 1);
    assert_eq!(std::mem::offset_of!(SetSubDeployerInput, user), 2);
    for allowed in [false, true] {
        for (variant, key) in [
            (
                RegisterAndAssociateNamedOutcomeFromTemplate,
                "registerAndAssociateNamedOutcomeFromTemplate",
            ),
            (RegisterQuestionFromTemplate, "registerQuestionFromTemplate"),
            (
                RegisterStandaloneOutcomeFromTemplate,
                "registerStandaloneOutcomeFromTemplate",
            ),
            (SettleOutcome, "settleOutcome"),
            (SettleQuestion, "settleQuestion"),
        ] {
            let user = Address([
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 254, 255,
            ]);
            let row = SetSubDeployerInput {
                variant,
                user,
                allowed,
            };
            for named in [true, false] {
                let mut expected = vec![if named { 0x83 } else { 0x93 }];
                if named {
                    expected.extend_from_slice(b"\xa7variant");
                }
                if key.len() >= 32 {
                    expected.extend_from_slice(&[0xd9, key.len() as u8]);
                } else {
                    expected.push(0xa0 + key.len() as u8);
                }
                expected.extend_from_slice(key.as_bytes());
                if named {
                    expected.extend_from_slice(b"\xa4user");
                }
                expected.extend_from_slice(b"\xd9\x2a0x000102030405060708090a0b0c0d0e0f1011feff");
                if named {
                    expected.extend_from_slice(b"\xa7allowed");
                }
                expected.push(0xc2 | allowed as u8);
                for capacity in [0, 1, 7, 42, expected.len() - 1, expected.len()] {
                    let mut buf = Buffer(Vec::with_capacity(capacity));
                    let mut owned = Owned::new(Vec::with_capacity(capacity));
                    if named {
                        row.serialize(&mut Borrowed::new(&mut buf).with_struct_map())
                            .unwrap();
                        let mut map = owned.with_struct_map();
                        row.serialize(&mut map).unwrap();
                        assert_eq!(map.into_inner(), expected);
                    } else {
                        row.serialize(&mut Borrowed::new(&mut buf)).unwrap();
                        row.serialize(&mut owned).unwrap();
                        assert_eq!(owned.into_inner(), expected);
                    }
                    assert_eq!(buf.0, expected);
                }
            }
        }
    }
}
