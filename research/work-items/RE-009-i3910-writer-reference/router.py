"""Attach the independent RPC group to the complete shard-router probe."""
from pathlib import Path
import sys

root=Path('research/work-items')
layout=Path(sys.argv[1]) / root
rt=layout/'RE-009-node115-storage-shard-router-byte-matches/db/src/db_hub.rs'
wr=layout/'RE-009-node115-db-router-construction/base/src/daily_liner.rs'
template=(root/'RE-009-node115-db-router-callers/index.rs').read_text()
src=template[template.index('struct Index {'):template.index('fn hourly(')]
src=src.replace('Writer::daily(', 'db_router::open_daily(').replace('.hourly()', '.into_hourly()')
src=src.replace('writer.flush = true;', 'writer.extra_flush = 1;')
wr.write_text(wr.read_text().replace('    extra_flush: u8,','    pub extra_flush: u8,'))
rs=rt.read_text()
rs=rs.replace('fn keep() {','''fn keep() {
    black_box(index as *const ());
    black_box(std::ptr::drop_in_place::<Index> as *const ());
    black_box(std::ptr::drop_in_place::<Writer> as *const ());
    black_box(std::ptr::drop_in_place::<Route<4>> as *const ());
    black_box(std::ptr::drop_in_place::<Route<8>> as *const ());''')
mode=sys.argv[2] if len(sys.argv)>2 else 'journal'
if mode in ('option','staged_option'):
    rs=rs.replace('    pending: Option<Tree<N>>,\n    table: Table,\n    writer: Option<Writer>,',
                  '    table: Table,\n    writer: Option<Writer>,\n    pending: Option<Tree<N>>,')
else:
    rs=rs.replace('    pending: Option<Tree<N>>,\n    table: Table,\n    writer: Option<Writer>,',
                  '    table: Table,\n    writer: Journal,\n    pending: Option<Tree<N>>,')
    rs=rs.replace('            None\n        } else {\n            Some(db_router::open_daily(', 
                  '            Journal::Disabled\n        } else {\n            Journal::Daily(db_router::open_daily(')
    rs+='\nenum Journal { Disabled, Daily(Writer), Pending }\n'
if mode.startswith('staged'):
    rs=rs.replace('struct Route<const N: usize>', 'struct Built<const N: usize>')
    rs=rs.replace('-> Route<N>', '-> Built<N>').replace('    Route {', '    Built {')
    members=rs.split('struct Built<const N: usize> {')[1].split('}')[0].strip('\n').split('\n')
    assert len(members)==3
    rs=rs.replace('\n'.join(members), '\n'.join([members[-1], *members[:-1]]))
    rs+='\nstruct Route<const N: usize> {\n'+'\n'.join(members)+'\n}\n'
    rs+="""
impl<const N: usize> From<Built<N>> for Route<N> {
    #[inline]
    fn from(value: Built<N>) -> Self {
        Self { pending: value.pending, table: value.table, writer: value.writer }
    }
}
"""
    src=src.replace(', hub),', ', hub).into(),')
elif mode=='pending':
    rs=rs.replace('    table: Table,\n    writer: Journal,\n    pending: Option<Tree<N>>,',
                  '    pending: Option<Tree<N>>,\n    table: Table,\n    writer: Journal,')
if mode in ('stream','buffer','file','inbuffer','slot','update','ordered'):
    rs=rs.replace('    black_box(drop_in_place::<db_router::RecordWriter> as *const ());',
                  '''    black_box(drop_in_place::<db_router::daily_liner::Registration> as *const ());
    black_box(db_router::daily_liner::Liner::writer as *const ());''')
    stream=wr.read_text().replace('use backend::Registration;', 'pub use backend::Registration;')
    wr.write_text(stream+'\npub use node115_base::liner::Liner;\n')
if mode in ('buffer','file','inbuffer'):
    new='BufWriter<File>' if mode=='buffer' else 'File'
    rs=rs.replace('drop_in_place::<Option<BufWriter<File>>>', 'drop_in_place::<'+new+'>')
    if mode=='inbuffer':
        rs=rs.replace('    black_box(drop_in_place::<File> as *const ());','')
if mode in ('slot','update','ordered'):
    start=rs.index('    Route {\n        pending: if')
    end=rs.index('\n}\n',start)
    build=rs[start:end]
    pending=build.split('pending: ')[1].split(',\n        table:')[0]
    table=build.split('table: ')[1].split(',\n        writer:')[0]
    writer=build.split('writer: ')[1].split(',\n    }')[0]
    local='    let pending = '+pending+';\n    let table = '+table+';\n    '
    if mode=='slot':
        local+='let mut value = Route { pending, table, writer: Journal::Disabled };\n    value.writer = '+writer+';\n    value'
    elif mode=='update':
        local+='let value = Route { pending, table, writer: Journal::Disabled };\n    Route { writer: '+writer+', ..value }'
    else:
        local+='let writer = '+writer+';\n    Route { pending, table, writer }'
    rs=rs[:start]+local+rs[end:]
assert 'db: h[' in rs
rt.write_text(rs+'\n'+src)
