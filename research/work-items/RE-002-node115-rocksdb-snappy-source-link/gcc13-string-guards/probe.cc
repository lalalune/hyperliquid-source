#include <string>
template<int I> std::string part(char* a,char* b){return std::string(a+I,b);}
template std::string part<0>(char*,char*);
template std::string part<1>(char*,char*);
template std::string part<2>(char*,char*);
template std::string part<3>(char*,char*);
#include <vector>
template std::vector<std::string>::~vector();
template<int I> std::string fixed(const char* a,const char* b){return std::string(a+I,b);}
template std::string fixed<0>(const char*,const char*);
template std::string fixed<1>(const char*,const char*);
