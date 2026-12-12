cmake_minimum_required(VERSION 3.10)
project(bytrader CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(BYTR_STATIC "build a fully static binary" ON)

add_executable(bytrader
  src/main.cpp
  src/bytr.cpp
  src/bytr2.cpp
  src/sha256.cpp
  src/delta.cpp
  src/lzma2.cpp
  src/lzma/Lzma2Enc.c
  src/lzma/LzmaEnc.c
  src/lzma/LzFind.c
  src/lzma/LzFindOpt.c
  src/lzma/Lzma2Dec.c
  src/lzma/LzmaDec.c
  src/lzma/Bra86.c
  src/lzma/Bra.c
  src/lzma/CpuArch.c
  src/lzma/Alloc.c
)

target_compile_options(bytrader PRIVATE -O2 -Wall)
target_compile_definitions(bytrader PRIVATE Z7_ST Z7_LONG_VERSION=0)

if(BYTR_STATIC)
  if(WIN32 OR MINGW)
    target_link_options(bytrader PRIVATE -static)
  else()
    target_link_options(bytrader PRIVATE -static-libstdc++ -static-libgcc)
  endif()
endif()
