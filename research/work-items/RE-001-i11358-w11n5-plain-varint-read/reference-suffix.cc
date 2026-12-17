// SPDX-License-Identifier: MIT
int main() {
  std::string line;
  while (std::getline(std::cin,line)) {
    std::istringstream in(line);
    uint32_t offset,end,mmap,fail,out,count;
    std::string hex, data;
    in >> offset >> end >> mmap >> fail >> out >> count >> hex;
    if (hex != "-") for (size_t i=0; i<hex.size(); i+=2)
      data.push_back(static_cast<char>(std::stoul(hex.substr(i,2),nullptr,16)));
    if (offset>end || end>data.size()) return 2;
    Info info{end};
    PlainTableFileReader reader{&info,&data,mmap!=0,fail!=0};
    bool ok = reader.ReadVarint32NonMmap(offset,&out,&count);
    std::cout << ok << ' ' << out << ' ' << count << ' '
              << reader.request << ' ' << reader.calls << '\n';
  }
}
