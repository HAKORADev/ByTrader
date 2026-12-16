cmake_minimum_required(VERSION 3.10)
project(bytrader CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(BYTR_STATIC "build a fully static binary" ON)

# core library: everything except the CLI front-end. Embed it in a launcher,
# installer or game via include/bytrader.h (see LIBRARY.md).
add_library(bytrader_core STATIC
  src/bytr.cpp
  src/bytr2.cpp
  src/auto.cpp
  src/sha256.cpp
  src/gpu.cpp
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
target_include_directories(bytrader_core
  PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src
         ${CMAKE_CURRENT_SOURCE_DIR}/src/lzma)
target_compile_definitions(bytrader_core PUBLIC Z7_ST Z7_LONG_VERSION=0 BYTR_HAS_GPU)
target_compile_options(bytrader_core PRIVATE -O2 -Wall)

add_executable(bytrader src/main.cpp)
target_link_libraries(bytrader PRIVATE bytrader_core)
target_compile_options(bytrader PRIVATE -O2 -Wall)

# session-45: app icon + VERSIONINFO for the exe (and thus for associated
# .bytr files — a terminalophobic user double-clicking a .bytr sees the
# ByTrader mark, not the blank-exe placeholder). Numeric ID 1 — see bytr.rc.
if(WIN32 OR MINGW)
  target_sources(bytrader PRIVATE build/bytr.rc)
endif()

if(BYTR_STATIC)
  if(WIN32 OR MINGW)
    target_link_options(bytrader PRIVATE -static)
  else()
    target_link_options(bytrader PRIVATE -static-libstdc++ -static-libgcc)
  endif()
endif()

install(TARGETS bytrader bytrader_core
        RUNTIME DESTINATION bin
        ARCHIVE DESTINATION lib)
install(FILES include/bytrader.h DESTINATION include)
