use std::hint::black_box;
fn emit<W:std::io::Write,C:rmp_serde::config::SerializerConfig>(s:&mut rmp_serde::Serializer<W,C>,v:&SubAccount) {
    black_box(Serializer::serialize_newtype_struct::<H160>)(&mut *s,black_box("Address"),&v.master.0).unwrap();
    black_box(Serializer::serialize_str)(&mut *s,&v.name).unwrap();
    v.serialize(&mut *s).unwrap();
    black_box(SubAccount::serialize::<&mut rmp_serde::Serializer<W,C>> as fn(_,_) -> Result<(), rmp_serde::encode::Error>)(v,s).unwrap();
}
fn main() {
    let v=black_box(SubAccount{name:"hi".into(),sub_account_user:Address(H160([1;20])),master:Address(H160([2;20]))});
    let mut buf=Vec::new();
    emit(&mut rmp_serde::Serializer::new(&mut buf).with_struct_map(), &v);
    emit(&mut rmp_serde::Serializer::new(Vec::new()).with_struct_map(), &v);
}
