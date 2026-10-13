// Linux <sys/inotify.h>. File change notification is not provided here: creating a watch fails.
#ifndef APS5_MACOS_SHIM_SYS_INOTIFY_H
#define APS5_MACOS_SHIM_SYS_INOTIFY_H
#include <cerrno>
#include <cstdint>
struct inotify_event {
    int wd;
    std::uint32_t mask;
    std::uint32_t cookie;
    std::uint32_t len;
    char name[];
};
#define IN_ACCESS 0x00000001
#define IN_MODIFY 0x00000002
#define IN_ATTRIB 0x00000004
#define IN_CLOSE_WRITE 0x00000008
#define IN_CLOSE_NOWRITE 0x00000010
#define IN_OPEN 0x00000020
#define IN_MOVED_FROM 0x00000040
#define IN_MOVED_TO 0x00000080
#define IN_CREATE 0x00000100
#define IN_DELETE 0x00000200
#define IN_DELETE_SELF 0x00000400
#define IN_MOVE_SELF 0x00000800
#define IN_UNMOUNT 0x00002000
#define IN_Q_OVERFLOW 0x00004000
#define IN_IGNORED 0x00008000
#define IN_ONLYDIR 0x01000000
#define IN_DONT_FOLLOW 0x02000000
#define IN_EXCL_UNLINK 0x04000000
#define IN_MASK_ADD 0x20000000
#define IN_ISDIR 0x40000000
#define IN_MOVE (IN_MOVED_FROM | IN_MOVED_TO)
#define IN_CLOEXEC 02000000
#define IN_NONBLOCK 04000
inline int inotify_init1(int) {
    errno = ENOSYS;
    return -1;
}
inline int inotify_add_watch(int, const char*, std::uint32_t) {
    errno = ENOSYS;
    return -1;
}
inline int inotify_rm_watch(int, int) {
    errno = ENOSYS;
    return -1;
}
#endif
