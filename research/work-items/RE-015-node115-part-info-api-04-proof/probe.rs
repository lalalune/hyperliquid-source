use node115_info_request_value::to_value;
#[path = "../../../src/node115-info-request-value/src/unit_content.rs"]
mod unit_content;
use node115_info_request_value::RequestValue::*;
use unit_content::{UnitContent::*, UnitRequestError::*, decode_unit_request};

fn main() {
    let extra = [("x", Null), ("y", Object(vec![("z", Bool(false))]))];
    let seq = [Null, Bool(true)];
    for tag in std::env::args().skip(1) {
        match decode_unit_request(&tag, Map(&[])) {
            Err(NotUnitTag) => println!("{tag} other"),
            Ok(request) => {
                assert_eq!(decode_unit_request(&tag, Map(&extra)), Ok(request.clone()));
                assert_eq!(
                    decode_unit_request(&tag, Sequence(&[])),
                    Ok(request.clone())
                );
                for n in 1..=2 {
                    assert_eq!(
                        decode_unit_request(&tag, Sequence(&seq[..n])),
                        Err(InvalidLength(n))
                    );
                }
                assert_eq!(
                    to_value(&request),
                    Object(vec![("type", String(tag.clone()))])
                );
                println!("{tag} {request:?}");
            }
            Err(error) => panic!("{tag} {error:?}"),
        }
    }
}
