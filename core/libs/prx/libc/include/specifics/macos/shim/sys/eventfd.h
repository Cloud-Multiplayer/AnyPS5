// Linux <sys/eventfd.h>. There is no single-descriptor event object here; creating one fails, and the
// caller reports the feature that needed it.
#ifndef APS5_MACOS_SHIM_SYS_EVENTFD_H
#define APS5_MACOS_SHIM_SYS_EVENTFD_H
#include <cerrno>
#include <cstdint>
#define EFD_CLOEXEC 02000000
#define EFD_NONBLOCK 04000
typedef std::uint64_t eventfd_t;
inline int eventfd(unsigned int, int) {
    errno = ENOSYS;
    return -1;
}
#endif
