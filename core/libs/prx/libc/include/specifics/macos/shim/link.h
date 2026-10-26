// macOS stand-in for glibc's <link.h>. Guest modules stay ELF images on macOS (mapped by core/macos/loader),
// so the code that walks ELF program headers keeps working; the loader implements these entry points.
#ifndef PRX_LIBC_INCLUDE_SPECIFICS_MACOS_SHIM_LINK_H
#define PRX_LIBC_INCLUDE_SPECIFICS_MACOS_SHIM_LINK_H
// The program header and dl_phdr_info declarations are specifics/linux/ElfTypes.hpp's; this adds the rest of
// <link.h> that the libraries use.
#include "prx/libc/include/specifics/linux/ElfTypes.hpp"

#include <cstddef>
#include <cstdint>
#include <dlfcn.h>

struct Elf64_Dyn {
    std::int64_t d_tag;
    union {
        std::uint64_t d_val;
        std::uint64_t d_ptr;
    } d_un;
};

#define ElfW(type) Elf64_##type

struct link_map {
    std::uintptr_t l_addr;
    char* l_name;
    Elf64_Dyn* l_ld;
    link_map* l_next;
    link_map* l_prev;
};

static constexpr std::uint32_t PT_DYNAMIC = 2;
static constexpr std::uint32_t PT_TLS = 7;
static constexpr std::uint32_t PF_R = 4;
static constexpr std::int64_t DT_NULL = 0;
static constexpr std::int64_t DT_INIT = 12;
static constexpr std::int64_t DT_FINI = 13;
static constexpr int RTLD_DL_LINKMAP = 2;

extern "C" {
// Guest modules only: fails for an address inside a native image.
int dladdr1(const void* address, Dl_info* info, void** extra, int flags);
}

#endif
