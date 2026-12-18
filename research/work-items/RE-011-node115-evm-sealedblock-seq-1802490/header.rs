// Generated from the committed SealedHeaderWire derive with serde_derive 1.0.229.
// The two explicit inline hints and visit_u8 override are reconstruction choices.
// The override preserves the serde Visitor default unsigned-byte rejection.
#[doc(hidden)]
#[allow(non_upper_case_globals, unused_attributes, unused_qualifications,
clippy :: absolute_paths,)]
const _: () =
    {
        #[allow(unused_extern_crates, clippy :: useless_attribute)]
        extern crate serde as _serde;
        #[automatically_derived]
        impl<'de> _serde::Deserialize<'de> for SealedHeaderWire {
            #[inline(always)]
            fn deserialize<__D>(__deserializer: __D)
                -> _serde::__private229::Result<Self, __D::Error> where
                __D: _serde::Deserializer<'de> {
                #[allow(non_camel_case_types)]
                #[doc(hidden)]
                enum __Field { __field0, __field1, __ignore, }
                #[doc(hidden)]
                struct __FieldVisitor;
                #[automatically_derived]
                impl<'de> _serde::de::Visitor<'de> for __FieldVisitor {
                    type Value = __Field;
                    fn expecting(&self,
                        __formatter: &mut _serde::__private229::Formatter)
                        -> _serde::__private229::fmt::Result {
                        _serde::__private229::Formatter::write_str(__formatter,
                            "field identifier")
                    }
                    fn visit_u64<__E>(self, __value: u64)
                        -> _serde::__private229::Result<Self::Value, __E> where
                        __E: _serde::de::Error {
                        match __value {
                            0u64 => _serde::__private229::Ok(__Field::__field0),
                            1u64 => _serde::__private229::Ok(__Field::__field1),
                            _ => _serde::__private229::Ok(__Field::__ignore),
                        }
                    }
                    fn visit_str<__E>(self, __value: &str)
                        -> _serde::__private229::Result<Self::Value, __E> where
                        __E: _serde::de::Error {
                        match __value {
                            "hash" => _serde::__private229::Ok(__Field::__field0),
                            "header" => _serde::__private229::Ok(__Field::__field1),
                            _ => { _serde::__private229::Ok(__Field::__ignore) }
                        }
                    }
                    fn visit_bytes<__E>(self, __value: &[u8])
                        -> _serde::__private229::Result<Self::Value, __E> where
                        __E: _serde::de::Error {
                        match __value {
                            b"hash" => _serde::__private229::Ok(__Field::__field0),
                            b"header" => _serde::__private229::Ok(__Field::__field1),
                            _ => { _serde::__private229::Ok(__Field::__ignore) }
                        }
                    }
                }
                #[automatically_derived]
                impl<'de> _serde::Deserialize<'de> for __Field {
                    #[inline]
                    fn deserialize<__D>(__deserializer: __D)
                        -> _serde::__private229::Result<Self, __D::Error> where
                        __D: _serde::Deserializer<'de> {
                        _serde::Deserializer::deserialize_identifier(__deserializer,
                            __FieldVisitor)
                    }
                }
                #[doc(hidden)]
                struct __Visitor<'de> {
                    marker: _serde::__private229::PhantomData<SealedHeaderWire>,
                    lifetime: _serde::__private229::PhantomData<&'de ()>,
                }
                #[automatically_derived]
                impl<'de> _serde::de::Visitor<'de> for __Visitor<'de> {
                    type Value = SealedHeaderWire;
                    #[inline(always)]
                    fn visit_u8<E: _serde::de::Error>(self, value: u8) -> Result<Self::Value, E> {
                        Err(E::invalid_type(_serde::de::Unexpected::Unsigned(value.into()), &self))
                    }

                    fn expecting(&self,
                        __formatter: &mut _serde::__private229::Formatter)
                        -> _serde::__private229::fmt::Result {
                        _serde::__private229::Formatter::write_str(__formatter,
                            "struct SealedHeaderWire")
                    }
                    #[inline]
                    fn visit_seq<__A>(self, mut __seq: __A)
                        -> _serde::__private229::Result<Self::Value, __A::Error>
                        where __A: _serde::de::SeqAccess<'de> {
                        let __field0 =
                            match _serde::de::SeqAccess::next_element::<B256>(&mut __seq)?
                                {
                                _serde::__private229::Some(__value) => __value,
                                _serde::__private229::None =>
                                    return _serde::__private229::Err(_serde::de::Error::invalid_length(0usize,
                                                &"struct SealedHeaderWire with 2 elements")),
                            };
                        let __field1 =
                            match _serde::de::SeqAccess::next_element::<Header>(&mut __seq)?
                                {
                                _serde::__private229::Some(__value) => __value,
                                _serde::__private229::None =>
                                    return _serde::__private229::Err(_serde::de::Error::invalid_length(1usize,
                                                &"struct SealedHeaderWire with 2 elements")),
                            };
                        _serde::__private229::Ok(SealedHeaderWire {
                                hash: __field0,
                                header: __field1,
                            })
                    }
                    #[inline]
                    fn visit_map<__A>(self, mut __map: __A)
                        -> _serde::__private229::Result<Self::Value, __A::Error>
                        where __A: _serde::de::MapAccess<'de> {
                        let mut __field0: _serde::__private229::Option<B256> =
                            _serde::__private229::None;
                        let mut __field1: _serde::__private229::Option<Header> =
                            _serde::__private229::None;
                        while let _serde::__private229::Some(__key) =
                                _serde::de::MapAccess::next_key::<__Field>(&mut __map)? {
                            match __key {
                                __Field::__field0 => {
                                    if _serde::__private229::Option::is_some(&__field0) {
                                        return _serde::__private229::Err(<__A::Error as
                                                        _serde::de::Error>::duplicate_field("hash"));
                                    }
                                    __field0 =
                                        _serde::__private229::Some(_serde::de::MapAccess::next_value::<B256>(&mut __map)?);
                                }
                                __Field::__field1 => {
                                    if _serde::__private229::Option::is_some(&__field1) {
                                        return _serde::__private229::Err(<__A::Error as
                                                        _serde::de::Error>::duplicate_field("header"));
                                    }
                                    __field1 =
                                        _serde::__private229::Some(_serde::de::MapAccess::next_value::<Header>(&mut __map)?);
                                }
                                _ => {
                                    let _ =
                                        _serde::de::MapAccess::next_value::<_serde::de::IgnoredAny>(&mut __map)?;
                                }
                            }
                        }
                        let __field0 =
                            match __field0 {
                                _serde::__private229::Some(__field0) => __field0,
                                _serde::__private229::None =>
                                    _serde::__private229::de::missing_field("hash")?,
                            };
                        let __field1 =
                            match __field1 {
                                _serde::__private229::Some(__field1) => __field1,
                                _serde::__private229::None =>
                                    _serde::__private229::de::missing_field("header")?,
                            };
                        _serde::__private229::Ok(SealedHeaderWire {
                                hash: __field0,
                                header: __field1,
                            })
                    }
                }
                #[doc(hidden)]
                const FIELDS: &'static [&'static str] = &["hash", "header"];
                _serde::Deserializer::deserialize_struct(__deserializer,
                    "SealedHeaderWire", FIELDS,
                    __Visitor {
                        marker: _serde::__private229::PhantomData::<SealedHeaderWire>,
                        lifetime: _serde::__private229::PhantomData,
                    })
            }
        }
    };

#[cfg(test)]
mod sealedblock_byte_reader_tests {
    use super::*;

    fn reject(bytes: &[u8]) -> String {
        let seq = serde::de::value::SeqDeserializer::<_, rmp_serde::decode::Error>::new(
            bytes.iter().copied(),
        );
        match SealedBlockWire::deserialize(seq) {
            Ok(_) => panic!("a byte cannot deserialize as SealedHeaderWire"),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn empty_sequence_uses_block_length_expectation() {
        assert_eq!(reject(&[]), "invalid length 0, expected struct SealedBlockWire with 2 elements");
    }

    #[test]
    fn every_byte_rejects_at_the_header_field() {
        for byte in 0..=u8::MAX {
            assert_eq!(reject(&[byte]), format!(
                "invalid type: integer `{byte}`, expected struct SealedHeaderWire"));
        }
    }

    #[test]
    fn first_field_error_precedes_any_remaining_fields() {
        for byte in [0, 1, 127, 128, 255] {
            assert_eq!(reject(&[byte, 0, 255]), reject(&[byte]));
        }
    }
}
