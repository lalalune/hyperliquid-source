from pathlib import Path
import sys
p=Path(sys.argv[1])/'model/derive/src/de/struct_.rs'
s=p.read_text()
old='''                    quote! {
                        #func(&mut __map)?
                    }'''
if not (old in s):
    raise AssertionError()
p.write_text(s.replace(old,'''                    if params.local == "Reserve" && quote!(#field_ty).to_string()=="Time" {
                        quote!(_serde::de::MapAccess::next_value_seed(&mut __map, TimeSeed::<#field_ty, ()>(std::marker::PhantomData))?)
                    } else { quote!(#func(&mut __map)?) }''',1))
