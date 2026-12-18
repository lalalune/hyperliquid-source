use serde::__private229::ser::content::ContentSerializer;
use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[derive(Serialize)]
struct Token(u64);
struct Unvalidated<T>(T);
impl<T: Serialize> Serialize for Unvalidated<T> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Unvalidated", &self.0)
    }
}
#[derive(Serialize)]
struct UnvalidatedCollection<T>(T);
#[derive(Serialize)]
struct UnvalidatedString(UnvalidatedCollection<String>);
type Rows = Vec<(Unvalidated<Token>, UnvalidatedString)>;
type Writer = ContentSerializer<rmp_serde::encode::Error>;
struct HexId([u8; 16]);
impl Serialize for HexId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut buffer = [0; 34];
        impl_serde::serialize::serialize_raw(&mut buffer, &self.0, s)
    }
}
#[derive(Serialize)]
struct Cloid(HexId);
mod prices;
fn main() {
    prices::probe();
    black_box(Writer::serialize_newtype_variant::<Ip> as *const ());
    use serde::__private229::ser::content::SerializeStruct;
    use serde::ser::SerializeStruct as _;
    black_box(token_pairs::append_field as *const ());
    black_box(
        ContentSerializer::<serde_json::Error>::serialize_newtype_struct::<HexId> as *const (),
    );
    black_box(SerializeStruct::<serde_json::Error>::serialize_field::<Option<Cloid>> as *const ());
    black_box(
        ContentSerializer::<serde_json::Error>::serialize_newtype_struct::<Rows> as *const (),
    );
    black_box(Unvalidated::<Token>::serialize::<Writer> as *const ());
    black_box(Unvalidated::<Token>::serialize::<ContentSerializer<serde_json::Error>> as *const ());
    black_box(token_pairs::append as *const ());
    black_box(Writer::serialize_newtype_struct::<Rows> as *const ());
}

#[test]
fn pair_boundaries() {
    use serde::__private229::ser::content::Content;
    for keys in [vec![], vec![0, u64::MAX]] {
        let rows: Rows = keys
            .iter()
            .map(|&n| {
                (
                    Unvalidated(Token(n)),
                    UnvalidatedString(UnvalidatedCollection(n.to_string())),
                )
            })
            .collect();
        let encoded = Writer::new()
            .serialize_newtype_struct("UnvalidatedCollection", &rows)
            .unwrap();
        let json = ContentSerializer::<serde_json::Error>::new()
            .serialize_newtype_struct("UnvalidatedCollection", &rows)
            .unwrap();
        assert_eq!(
            rmp_serde::to_vec(&encoded).unwrap(),
            rmp_serde::to_vec(&rows).unwrap()
        );
        assert_eq!(
            serde_json::to_vec(&json).unwrap(),
            serde_json::to_vec(&rows).unwrap()
        );
        match &encoded {
            Content::NewtypeStruct("UnvalidatedCollection", inner) => match &**inner {
                Content::Seq(items) => assert_eq!(items.len(), keys.len()),
                _ => panic!("expected sequence"),
            },
            _ => panic!("expected collection"),
        }
        assert_eq!(
            serde_json::to_vec(&encoded).unwrap(),
            serde_json::to_vec(&rows).unwrap()
        );
    }
}

#[test]
fn order_field() {
    use serde::ser::SerializeStruct;
    for (value, expected) in [
        (None, "null".to_owned()),
        (
            Some(Cloid(HexId([0; 16]))),
            format!("\"0x{}\"", "00".repeat(16)),
        ),
        (
            Some(Cloid(HexId([255; 16]))),
            format!("\"0x{}\"", "ff".repeat(16)),
        ),
    ] {
        let mut fields = ContentSerializer::<serde_json::Error>::new()
            .serialize_struct("Order", 1)
            .unwrap();
        fields.serialize_field("c", &value).unwrap();
        assert_eq!(
            serde_json::to_string(&fields.end().unwrap()).unwrap(),
            format!("{{\"c\":{expected}}}")
        );
    }
}
// Adapted from serde_core 1.0.229 src/ser/impls.rs, MIT (see LICENSE-serde-MIT).
// The width type retains the 1..=3 bound when the trailing digits are outlined.
const DEC_DIGITS_LUT: &[u8] = b"\
      0001020304050607080910111213141516171819\
      2021222324252627282930313233343536373839\
      4041424344454647484950515253545556575859\
      6061626364656667686970717273747576777879\
      8081828384858687888990919293949596979899";

#[repr(usize)]
enum Width {
    One = 1,
    Two = 2,
    Three = 3,
}
#[inline(always)]
fn format_u8(mut n: u8, out: &mut [u8]) -> Width {
    if n >= 100 {
        let d1 = ((n % 100) << 1) as usize;
        n /= 100;
        out[0] = b'0' + n;
        out[1] = DEC_DIGITS_LUT[d1];
        out[2] = DEC_DIGITS_LUT[d1 + 1];
        Width::Three
    } else if n >= 10 {
        let d1 = (n << 1) as usize;
        out[0] = DEC_DIGITS_LUT[d1];
        out[1] = DEC_DIGITS_LUT[d1 + 1];
        Width::Two
    } else {
        out[0] = b'0' + n;
        Width::One
    }
}

#[inline(never)]
fn trailing(n: u8, out: &mut [u8]) -> Width {
    format_u8(n, out)
}
struct Ip(std::net::Ipv4Addr);
impl Serialize for Ip {
    #[inline(always)]
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            const MAX_LEN: usize = 15;
            debug_assert_eq!(MAX_LEN, "101.102.103.104".len());
            let mut buf = [b'.'; MAX_LEN];
            let mut written = format_u8(self.0.octets()[0], &mut buf) as usize;
            for oct in &self.0.octets()[1..] {
                // Skip over delimiters that we initialized buf with
                written += trailing(*oct, &mut buf[written + 1..]) as usize + 1;
            }
            // Safety: We've only written ASCII bytes to the buffer, so it is valid UTF-8
            let buf = unsafe { str::from_utf8_unchecked(&buf[..written]) };
            serializer.serialize_str(buf)
        } else {
            self.0.octets().serialize(serializer)
        }
    }
}

#[test]
fn node_ip_octets() {
    use serde::__private229::ser::content::Content;
    for n in 0..=255 {
        let addr = std::net::Ipv4Addr::new(n, n, n, n);
        let actual = Writer::new()
            .serialize_newtype_variant("NodeIp", 0, "Ip", &Ip(addr))
            .unwrap();
        match actual {
            Content::NewtypeVariant("NodeIp", 0, "Ip", inner) => match *inner {
                Content::String(text) => assert_eq!(text, addr.to_string()),
                _ => panic!("expected dotted string"),
            },
            _ => panic!("expected NodeIp"),
        }
    }
}
