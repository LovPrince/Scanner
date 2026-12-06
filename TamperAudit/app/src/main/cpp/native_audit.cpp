#include <jni.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <set>
#include <string>
#include <vector>

namespace {

int raw_faccessat_errno(const char* path, int* out_errno) {
    errno = 0;
    int rc = static_cast<int>(syscall(SYS_faccessat, AT_FDCWD, path, F_OK));
    if (out_errno) *out_errno = (rc == 0) ? 0 : errno;
    return rc;
}

int raw_faccessat(const char* path) {
    return raw_faccessat_errno(path, nullptr);
}

int raw_open_ro_errno(const char* path, int* out_errno) {
    errno = 0;
    int fd = static_cast<int>(syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0));
    if (out_errno) *out_errno = (fd >= 0) ? 0 : errno;
    return fd;
}

int raw_open_ro(const char* path) {
    return raw_open_ro_errno(path, nullptr);
}

std::string raw_read_file(const char* path, size_t max_bytes = 512 * 1024) {
    int fd = raw_open_ro(path);
    if (fd < 0) return {};

    std::string out;
    char buf[4096];
    ssize_t n = 0;
    while (out.size() < max_bytes &&
           (n = static_cast<ssize_t>(syscall(SYS_read, fd, buf, sizeof(buf)))) > 0) {
        out.append(buf, static_cast<size_t>(n));
    }
    syscall(SYS_close, fd);
    return out;
}

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

jobjectArray to_java_string_array(JNIEnv* env, const std::vector<std::string>& items) {
    jclass strClass = env->FindClass("java/lang/String");
    jobjectArray arr = env->NewObjectArray(static_cast<jsize>(items.size()), strClass, nullptr);
    for (size_t i = 0; i < items.size(); ++i) {
        jstring js = env->NewStringUTF(items[i].c_str());
        env->SetObjectArrayElement(arr, static_cast<jsize>(i), js);
        env->DeleteLocalRef(js);
    }
    env->DeleteLocalRef(strClass);
    return arr;
}

bool connect_local_port(int port, int timeout_ms) {
    int sock = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sock < 0) return false;

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int rc = connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    bool connected = false;
    if (rc == 0) {
        connected = true;
    } else if (errno == EINPROGRESS) {
        pollfd pfd{};
        pfd.fd = sock;
        pfd.events = POLLOUT;
        if (poll(&pfd, 1, timeout_ms) > 0 && (pfd.revents & POLLOUT)) {
            int err = 0;
            socklen_t len = sizeof(err);
            if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0) {
                connected = true;
            }
        }
    }
    close(sock);
    return connected;
}

struct ExecRange {
    uintptr_t start;
    uintptr_t end;
    bool readable;
};

std::vector<ExecRange> find_lib_exec_ranges(const std::string& maps, const char* lib_name) {
    std::vector<ExecRange> ranges;
    size_t pos = 0;
    while (pos < maps.size()) {
        size_t end = maps.find('\n', pos);
        if (end == std::string::npos) end = maps.size();
        std::string line = maps.substr(pos, end - pos);
        pos = end + 1;

        if (line.find(lib_name) == std::string::npos) continue;

        size_t dash = line.find('-');
        size_t space = line.find(' ');
        if (dash == std::string::npos || space == std::string::npos || dash > space) continue;

        uintptr_t r_start = static_cast<uintptr_t>(std::strtoull(line.substr(0, dash).c_str(), nullptr, 16));
        uintptr_t r_end = static_cast<uintptr_t>(std::strtoull(line.substr(dash + 1, space - dash - 1).c_str(), nullptr, 16));
        if (space + 4 < line.size()) {
            bool is_r = (line[space + 1] == 'r');
            bool is_x = (line[space + 3] == 'x');
            if (is_x && r_end > r_start) {
                ranges.push_back({r_start, r_end, is_r});
            }
        }
    }
    return ranges;
}

bool is_inline_hooked(uintptr_t addr, const std::vector<ExecRange>& ranges) {
    bool can_read = false;
    uintptr_t min_addr = UINTPTR_MAX;
    uintptr_t max_addr = 0;
    for (const auto& r : ranges) {
        if (r.start < min_addr) min_addr = r.start;
        if (r.end > max_addr) max_addr = r.end;
        if (r.readable && addr >= r.start && addr + 16 <= r.end) {
            can_read = true;
        }
    }
    if (!can_read) return false;

#if defined(__aarch64__)
    const auto* insns = reinterpret_cast<const uint32_t*>(addr);
    for (int i = 0; i < 4; ++i) {
        uint32_t insn = insns[i];
        if (insn == 0xD61F0200u || insn == 0xD61F0220u) {
            return true;
        }
        if (i == 0 && (insn & 0xFC000000u) == 0x14000000u) {
            int32_t imm26 = static_cast<int32_t>(insn & 0x03FFFFFFu);
            if (imm26 & 0x02000000) imm26 |= ~0x03FFFFFF;
            intptr_t target = static_cast<intptr_t>(addr) + (static_cast<intptr_t>(imm26) << 2);
            if (target < static_cast<intptr_t>(min_addr) || target >= static_cast<intptr_t>(max_addr)) {
                return true;
            }
        }
    }
#elif defined(__arm__)
    const auto* insns32 = reinterpret_cast<const uint32_t*>(addr & ~static_cast<uintptr_t>(1));
    if (insns32[0] == 0xE51FF004u) return true;
    if (insns32[0] == 0xF000F8DFu || insns32[0] == 0xF8DFF000u) return true;
#elif defined(__x86_64__) || defined(__i386__)
    const auto* b = reinterpret_cast<const uint8_t*>(addr);
    if (b[0] == 0xE9) {
        int32_t rel = 0;
        std::memcpy(&rel, b + 1, sizeof(rel));
        intptr_t target = static_cast<intptr_t>(addr) + 5 + rel;
        if (target < static_cast<intptr_t>(min_addr) || target >= static_cast<intptr_t>(max_addr)) {
            return true;
        }
    }
    if (b[0] == 0xFF && b[1] == 0x25) return true;
#if defined(__x86_64__)
    if (b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0) return true;
#endif
#endif
    return false;
}

std::vector<std::string> split_ws(const std::string& s) {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
        if (i >= s.size()) break;
        size_t j = i;
        while (j < s.size() && s[j] != ' ' && s[j] != '\t') ++j;
        out.push_back(s.substr(i, j - i));
        i = j;
    }
    return out;
}

} // namespace

extern "C" {

JNIEXPORT jobjectArray JNICALL
Java_com_tamperaudit_detectors_NativeTamperDetector_nativeCheckRootPaths(
        JNIEnv* env, jobject /* thiz */) {
    static const char* kPaths[] = {
        "/sbin/su",
        "/system/bin/su",
        "/system/xbin/su",
        "/data/local/xbin/su",
        "/data/local/bin/su",
        "/data/local/su",
        "/su/bin/su",
        "/debug_ramdisk/su",
        "/sbin/.magisk",
        "/data/adb/magisk",
        "/data/adb/ksu",
        "/data/adb/ap",
        "/data/adb/modules",
        "/data/adb/lspd",
        "/data/adb/tricky_store"
    };

    std::vector<std::string> found;
    for (const char* path : kPaths) {
        if (raw_faccessat(path) == 0) {
            found.emplace_back(path);
        }
    }
    return to_java_string_array(env, found);
}

JNIEXPORT jobjectArray JNICALL
Java_com_tamperaudit_detectors_NativeTamperDetector_nativeScanProcMaps(
        JNIEnv* env, jobject /* thiz */) {
    static const char* kHookTokens[] = {
        "frida", "libgadget", "xposed", "edxposed", "lspd",
        "zygisk", "rezygisk", "riru", "substrate", "cydia",
        "sandhook", "yahfa", "libwhale", "libpine"
    };

    std::string maps = raw_read_file("/proc/self/maps");
    std::vector<std::string> findings;
    if (maps.empty()) return to_java_string_array(env, findings);

    std::set<std::string> seen_tokens;
    std::set<std::string> libc_paths;
    int anon_rwx_count = 0;
    int memfd_count = 0;
    int deleted_so_count = 0;

    size_t pos = 0;
    while (pos < maps.size()) {
        size_t end = maps.find('\n', pos);
        if (end == std::string::npos) end = maps.size();
        std::string line = maps.substr(pos, end - pos);
        pos = end + 1;

        std::string lower = to_lower(line);
        for (const char* tok : kHookTokens) {
            if (lower.find(tok) != std::string::npos && seen_tokens.insert(tok).second) {
                findings.push_back(std::string("HOOK:") + tok + ": " + line);
            }
        }

        auto cols = split_ws(line);
        if (cols.size() >= 2) {
            const std::string& perms = cols[1];
            bool is_exec = perms.size() >= 3 && perms[2] == 'x';
            bool has_path = cols.size() >= 6;
            const std::string path = has_path ? cols[5] : "";

            if (is_exec && has_path && path.find("libc.so") != std::string::npos) {
                libc_paths.insert(path);
            }

            if (perms == "rwxp" && !has_path) {
                anon_rwx_count++;
                if (anon_rwx_count <= 5) {
                    findings.push_back(std::string("RWX:") + line);
                }
            } else if (is_exec && has_path) {
                std::string path_lower = to_lower(path);
                if (path_lower.find("memfd:") != std::string::npos &&
                    path_lower.find("jit-cache") == std::string::npos &&
                    path_lower.find("jit-zygote") == std::string::npos) {
                    memfd_count++;
                    if (memfd_count <= 5) {
                        findings.push_back(std::string("MEMFD:") + line);
                    }
                } else if (line.find("(deleted)") != std::string::npos &&
                           path_lower.find(".so") != std::string::npos) {
                    deleted_so_count++;
                    if (deleted_so_count <= 5) {
                        findings.push_back(std::string("DELETED:") + line);
                    }
                }
            }
        }
    }

    if (libc_paths.size() > 1) {
        findings.push_back("DUPLICATE_LIBC:Multiple libc.so mappings detected (" +
                           std::to_string(libc_paths.size()) + ")");
    }
    return to_java_string_array(env, findings);
}

JNIEXPORT jobjectArray JNICALL
Java_com_tamperaudit_detectors_NativeTamperDetector_nativeCheckLibcHooks(
        JNIEnv* env, jobject /* thiz */) {
    static const char* kSymbols[] = {
        "open", "openat", "faccessat", "fstatat", "readlink",
        "access", "fopen", "fgets", "connect", "__system_property_get", "stat"
    };

    std::string maps = raw_read_file("/proc/self/maps");
    auto libc_ranges = find_lib_exec_ranges(maps, "libc.so");
    std::vector<std::string> findings;

    for (const char* sym : kSymbols) {
        void* ptr = dlsym(RTLD_DEFAULT, sym);
        if (!ptr) continue;

        Dl_info info{};
        if (dladdr(ptr, &info) != 0) {
            std::string fname = info.dli_fname ? info.dli_fname : "";
            if (fname.find("libc.so") == std::string::npos) {
                findings.push_back(std::string("DLSYM:") + sym + " resolved to " +
                                   (fname.empty() ? "<anonymous>" : fname));
                continue;
            }
        }

        if (!libc_ranges.empty() && is_inline_hooked(reinterpret_cast<uintptr_t>(ptr), libc_ranges)) {
            findings.push_back(std::string("INLINE:") + sym + " prologue trampoline detected");
        }
    }
    return to_java_string_array(env, findings);
}

JNIEXPORT jobjectArray JNICALL
Java_com_tamperaudit_detectors_NativeTamperDetector_nativeScanMountInfo(
        JNIEnv* env, jobject /* thiz */) {
    std::string mountinfo = raw_read_file("/proc/self/mountinfo");
    std::string mounts = raw_read_file("/proc/self/mounts");
    std::vector<std::string> findings;

    if (mountinfo.empty()) return to_java_string_array(env, findings);

    std::set<std::string> mountinfo_points;
    size_t pos = 0;
    while (pos < mountinfo.size()) {
        size_t end = mountinfo.find('\n', pos);
        if (end == std::string::npos) end = mountinfo.size();
        std::string line = mountinfo.substr(pos, end - pos);
        pos = end + 1;

        auto cols = split_ws(line);
        if (cols.size() < 7) continue;

        const std::string& root = cols[3];
        const std::string& mount_point = cols[4];
        mountinfo_points.insert(mount_point);

        std::string fs_type;
        std::string mount_source;
        for (size_t i = 5; i + 2 < cols.size(); ++i) {
            if (cols[i] == "-") {
                fs_type = cols[i + 1];
                mount_source = cols[i + 2];
                break;
            }
        }

        std::string lower = to_lower(line);
        bool suspicious_source =
            lower.find("magisk") != std::string::npos ||
            lower.find("/data/adb") != std::string::npos ||
            mount_source == "KSU" ||
            mount_source == "APatch" ||
            lower.find("/debug_ramdisk") != std::string::npos;

        bool system_target =
            mount_point == "/system" ||
            mount_point == "/system/bin" ||
            mount_point == "/system/xbin" ||
            mount_point == "/system/etc/hosts" ||
            mount_point == "/vendor" ||
            mount_point == "/product";

        if (suspicious_source) {
            findings.push_back("MOUNT:" + mount_source + " -> " + mount_point + " (" + fs_type + ")");
        } else if (system_target && (fs_type == "overlay" || fs_type == "tmpfs")) {
            findings.push_back("SYS_MOUNT:" + fs_type + " on " + mount_point + " (root=" + root + ")");
        } else if (system_target && root.find("(deleted)") != std::string::npos) {
            findings.push_back("DELETED_MOUNT:" + mount_point + " root=" + root);
        }
    }

    if (mounts.empty() && !mountinfo_points.empty()) {
        findings.push_back("DISCREPANCY:/proc/self/mounts empty while mountinfo populated");
    }
    return to_java_string_array(env, findings);
}

JNIEXPORT jobjectArray JNICALL
Java_com_tamperaudit_detectors_NativeTamperDetector_nativeCheckStealthAndSepolicy(
        JNIEnv* env, jobject /* thiz */) {
    std::vector<std::string> findings;

    // 1. Syscall errno discrepancy probes (faccessat vs fstatat vs openat)
    static const char* kStealthPaths[] = {
        "/data/adb", "/data/adb/ksu", "/data/adb/magisk",
        "/data/adb/ap", "/sbin/su", "/system/xbin/su"
    };
    for (const char* path : kStealthPaths) {
        int err_acc = 0;
        int err_open = 0;
        int err_stat = 0;
        int acc_rc = raw_faccessat_errno(path, &err_acc);
        int fd = raw_open_ro_errno(path, &err_open);
        if (fd >= 0) syscall(SYS_close, fd);
        struct stat st{};
        errno = 0;
        int stat_rc = fstatat(AT_FDCWD, path, &st, AT_SYMLINK_NOFOLLOW);
        if (stat_rc != 0) err_stat = errno;

        if ((acc_rc == 0 && fd < 0 && err_open == ENOENT) ||
            (acc_rc < 0 && err_acc == ENOENT && (fd >= 0 || err_open == EACCES || err_open == EISDIR)) ||
            (acc_rc < 0 && err_acc == ENOENT && (stat_rc == 0 || err_stat == EACCES))) {
            findings.push_back(std::string("ERRNO:") + path + " faccessat=" +
                               std::to_string(err_acc) + " openat=" + std::to_string(err_open) +
                               " fstatat=" + std::to_string(err_stat));
        }
    }

    // 2. Dirty SELinux policy probes (paths untrusted_app must never read)
    static const char* kRestrictedPaths[] = {
        "/data/system/packages.xml",
        "/dev/kmem",
        "/dev/mem",
        "/proc/kmsg",
        "/data/misc/adb/adb_keys"
    };
    for (const char* path : kRestrictedPaths) {
        int fd = raw_open_ro(path);
        if (fd >= 0) {
            syscall(SYS_close, fd);
            findings.push_back(std::string("SEPOLICY_OPEN:") + path + " readable by untrusted_app!");
        }
    }

    // 3. Binary SELinux policy leak check
    std::string policy = raw_read_file("/sys/fs/selinux/policy", 2 * 1024 * 1024);
    if (!policy.empty()) {
        findings.push_back("SEPOLICY_READABLE:/sys/fs/selinux/policy readable (" +
                           std::to_string(policy.size()) + " bytes)");
        std::string policy_lower = to_lower(policy);
        for (const char* tok : {"magisk", "kernelsu", "apatch"}) {
            if (policy_lower.find(tok) != std::string::npos) {
                findings.push_back(std::string("SEPOLICY_RULE:symbol '") + tok + "' found in sepolicy");
            }
        }
    }

    return to_java_string_array(env, findings);
}

JNIEXPORT jobjectArray JNICALL
Java_com_tamperaudit_detectors_NativeTamperDetector_nativeCheckProcFdAndEnv(
        JNIEnv* env, jobject /* thiz */) {
    std::vector<std::string> findings;

    // 1. Scan /proc/self/fd symlinks for open handles to root/hook artifacts
    DIR* dir = opendir("/proc/self/fd");
    if (dir) {
        struct dirent* ent = nullptr;
        char target[512];
        while ((ent = readdir(dir)) != nullptr) {
            if (ent->d_name[0] == '.') continue;
            std::string link_path = std::string("/proc/self/fd/") + ent->d_name;
            ssize_t len = readlink(link_path.c_str(), target, sizeof(target) - 1);
            if (len > 0) {
                target[len] = '\0';
                std::string lower = to_lower(target);
                if (lower.find("/data/adb") != std::string::npos ||
                    lower.find("magisk") != std::string::npos ||
                    lower.find("frida") != std::string::npos ||
                    lower.find("lsposed") != std::string::npos ||
                    lower.find("zygisk") != std::string::npos ||
                    lower.find("tricky_store") != std::string::npos) {
                    findings.push_back(std::string("FD:") + ent->d_name + " -> " + target);
                }
            }
        }
        closedir(dir);
    }

    // 2. Native getenv() audit (bypasses Java System.getenv hooks)
    const char* ld_preload = std::getenv("LD_PRELOAD");
    if (ld_preload && ld_preload[0] != '\0') {
        findings.push_back(std::string("ENV:LD_PRELOAD=") + ld_preload);
    }
    const char* classpath = std::getenv("CLASSPATH");
    if (classpath && to_lower(classpath).find("xposed") != std::string::npos) {
        findings.push_back(std::string("ENV:CLASSPATH=") + classpath);
    }

    return to_java_string_array(env, findings);
}

JNIEXPORT jobjectArray JNICALL
Java_com_tamperaudit_detectors_NativeTamperDetector_nativeCheckHiddenAppData(
        JNIEnv* env, jobject /* thiz */, jobjectArray packageNames) {
    std::vector<std::string> detected;
    if (!packageNames) return to_java_string_array(env, detected);

    int baseline_err = 0;
    int baseline_rc = raw_faccessat_errno("/data/data/com.tamperaudit.nonexistent.probe.9999", &baseline_err);
    if (baseline_rc == 0 || baseline_err != ENOENT) {
        return to_java_string_array(env, detected);
    }

    jsize count = env->GetArrayLength(packageNames);
    for (jsize i = 0; i < count; ++i) {
        auto jpkg = static_cast<jstring>(env->GetObjectArrayElement(packageNames, i));
        if (!jpkg) continue;
        const char* pkg = env->GetStringUTFChars(jpkg, nullptr);
        if (pkg) {
            std::string path = std::string("/data/data/") + pkg;
            int err = 0;
            int rc = raw_faccessat_errno(path.c_str(), &err);
            if (rc == 0 || err == EACCES || err == EPERM) {
                detected.emplace_back(pkg);
            }
            env->ReleaseStringUTFChars(jpkg, pkg);
        }
        env->DeleteLocalRef(jpkg);
    }
    return to_java_string_array(env, detected);
}

JNIEXPORT jint JNICALL
Java_com_tamperaudit_detectors_NativeTamperDetector_nativeGetTracerPid(
        JNIEnv* /* env */, jobject /* thiz */) {
    std::string status = raw_read_file("/proc/self/status", 64 * 1024);
    if (status.empty()) return -1;

    size_t pos = 0;
    while (pos < status.size()) {
        size_t end = status.find('\n', pos);
        if (end == std::string::npos) end = status.size();
        std::string line = status.substr(pos, end - pos);
        pos = end + 1;

        if (line.rfind("TracerPid:", 0) == 0) {
            std::string val = line.substr(10);
            size_t first = val.find_first_not_of(" \t");
            if (first == std::string::npos) return 0;
            return std::atoi(val.substr(first).c_str());
        }
    }
    return 0;
}

JNIEXPORT jobjectArray JNICALL
Java_com_tamperaudit_detectors_NativeTamperDetector_nativeReadSystemProps(
        JNIEnv* env, jobject /* thiz */) {
    static const char* kProps[] = {
        "ro.debuggable",
        "ro.secure",
        "service.adb.root",
        "ro.boot.verifiedbootstate",
        "ro.boot.vbmeta.device_state",
        "ro.boot.flash.locked",
        "ro.boot.selinux",
        "ro.build.tags",
        "ro.kernel.qemu",
        "ro.build.fingerprint",
        "ro.product.model"
    };

    std::vector<std::string> results;
    char value[PROP_VALUE_MAX] = {0};
    for (const char* key : kProps) {
        std::memset(value, 0, sizeof(value));
        int len = __system_property_get(key, value);
        if (len > 0) {
            results.push_back(std::string(key) + "=" + std::string(value, static_cast<size_t>(len)));
        }
    }
    return to_java_string_array(env, results);
}

JNIEXPORT jintArray JNICALL
Java_com_tamperaudit_detectors_NativeTamperDetector_nativeCheckFridaPorts(
        JNIEnv* env, jobject /* thiz */) {
    static const int kPorts[] = {27042, 27043};
    std::vector<jint> open_ports;
    for (int port : kPorts) {
        if (connect_local_port(port, 100)) {
            open_ports.push_back(port);
        }
    }
    jintArray arr = env->NewIntArray(static_cast<jsize>(open_ports.size()));
    if (!open_ports.empty()) {
        env->SetIntArrayRegion(arr, 0, static_cast<jsize>(open_ports.size()), open_ports.data());
    }
    return arr;
}

} // extern "C"
