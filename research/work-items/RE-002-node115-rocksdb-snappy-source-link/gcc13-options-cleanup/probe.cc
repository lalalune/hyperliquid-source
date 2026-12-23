#include <functional>
#include <string>
namespace rocksdb {struct Status; struct ConfigOptions;struct DBOptions;struct ColumnFamilyOptions;}
using namespace rocksdb;
using A=std::function<Status(const ConfigOptions&,const std::string&,void*)>;
using B=std::function<Status(const DBOptions&,const ColumnFamilyOptions&,const std::string&,const void*)>;
template A::function(const A&);
template B::function(const B&);
