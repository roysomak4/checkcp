#include "checksum.h"

#include <array>
#include <cctype>
#include <condition_variable>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>

namespace fs = std::filesystem;

// Data moves in blocks of BLOCK bytes; up to RING blocks are in flight
// between the reading/writing thread and the hashing thread.
static constexpr size_t BLOCK = 1 << 20;
static constexpr size_t RING  = 4;

namespace {

// Owns a file descriptor and closes it on scope exit.
struct Fd {
    int fd = -1;
    explicit Fd(int f = -1) : fd(f) {}
    ~Fd() { if (fd >= 0) ::close(fd); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& o) noexcept : fd(o.release()) {}
    int release() { const int f = fd; fd = -1; return f; }
};

// Deletes a temp file on scope exit unless disarm() is called after it has
// been moved into place, so no failure path leaves temp files behind.
struct TempPath {
    fs::path path;
    TempPath() = default;
    TempPath(const TempPath&) = delete;
    TempPath& operator=(const TempPath&) = delete;
    ~TempPath() { if (!path.empty()) ::unlink(path.c_str()); }
    void disarm() { path.clear(); }
};

// Builds an exception from the current errno. Call it before anything else can change errno.
std::runtime_error sys_error(const std::string& what) {
    return std::runtime_error(what + ": " + std::generic_category().message(errno));
}

using MdCtx = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

MdCtx new_sha256_ctx() {
    MdCtx ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx)
        throw std::runtime_error("EVP_MD_CTX_new failed");
    if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1)
        throw std::runtime_error("EVP_DigestInit_ex failed");
    return ctx;
}

void digest_update(EVP_MD_CTX* ctx, const char* p, size_t n) {
    if (EVP_DigestUpdate(ctx, p, n) != 1)
        throw std::runtime_error("EVP_DigestUpdate failed");
}

// Opens a file for reading and checks it is a regular file. O_NONBLOCK keeps
// the open from hanging on a FIFO; it has no effect on reads from a regular
// file. Devices and FIFOs are refused: /dev/zero would be read forever.
Fd open_regular(const fs::path& path, struct stat& st, const std::string& what) {
    Fd fd(::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    if (fd.fd < 0)
        throw sys_error(what + path.string());
    if (::fstat(fd.fd, &st) != 0)
        throw sys_error("Cannot stat " + path.string());
    if (!S_ISREG(st.st_mode))
        throw std::runtime_error(path.string() + ": not a regular file");
    return fd;
}

void write_all(int fd, const char* p, size_t n, const fs::path& path) {
    while (n > 0) {
        const ssize_t w = ::write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            throw sys_error("Write error to: " + path.string());
        }
        p += w;
        n -= static_cast<size_t>(w);
    }
}

// Reads up to buf.size() bytes. Returns 0 at end of file and throws on a read
// error, so a failing read can't be mistaken for end of file.
size_t read_some(int fd, std::vector<char>& buf, const fs::path& path) {
    for (;;) {
        const ssize_t r = ::read(fd, buf.data(), buf.size());
        if (r >= 0)
            return static_cast<size_t>(r);
        if (errno != EINTR)
            throw sys_error("Read error from: " + path.string());
    }
}

fs::path dir_of(const fs::path& p) {
    return p.has_parent_path() ? p.parent_path() : fs::path(".");
}

// Creates a new, uniquely named temp file in dir. O_CREAT|O_EXCL|O_NOFOLLOW
// means it can never be a pre-planted file or symlink. mode is reduced by the
// umask, as for any new file. tmp.path is set once the file exists.
Fd create_temp_in(const fs::path& dir, mode_t mode, TempPath& tmp, const std::string& what) {
    std::random_device rd;
    for (int attempt = 0; attempt < 100; ++attempt) {
        char suffix[17];
        std::snprintf(suffix, sizeof suffix, "%08x%08x", rd(), rd());
        const fs::path p = dir / (std::string(".checkcp-") + suffix + ".tmp");
        Fd fd(::open(p.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode));
        if (fd.fd >= 0) {
            tmp.path = p;
            return fd;
        }
        if (errno != EEXIST)
            throw sys_error(what + ": cannot create temp file in " + dir.string());
    }
    throw std::runtime_error(what + ": could not create a unique temp file in " + dir.string());
}

// Moves tmp into place at target. rename() replaces a symlink at target
// rather than following it, and readers never see a half-written file.
// With no_replace, an existing target is never replaced: link() fails
// atomically with EEXIST, closing the gap after the caller's -n check.
// Returns false if target already existed.
bool commit_temp(TempPath& tmp, const fs::path& target, bool no_replace, const std::string& what) {
    if (!no_replace) {
        if (::rename(tmp.path.c_str(), target.c_str()) != 0)
            throw sys_error(what);
        tmp.disarm();
        return true;
    }
    if (::link(tmp.path.c_str(), target.c_str()) == 0)
        return true;  // TempPath removes the temp name; target keeps the file.
    if (errno == EEXIST)
        return false;
    if (errno == EPERM || errno == ENOTSUP || errno == EOPNOTSUPP) {
        // No hard links on this filesystem (FAT, some network mounts):
        // fall back to check-then-rename.
        struct stat st;
        if (::lstat(target.c_str(), &st) == 0)
            return false;
        if (::rename(tmp.path.c_str(), target.c_str()) != 0)
            throw sys_error(what);
        tmp.disarm();
        return true;
    }
    throw sys_error(what);
}

// Replaces path with contents, atomically, without ever following a symlink at path.
void write_file_atomic(const fs::path& path, const std::string& contents) {
    const std::string what = "Cannot write sidecar: " + path.string();
    TempPath tmp;
    // 0666 minus the umask, the same mode the old std::ofstream code produced.
    Fd fd = create_temp_in(dir_of(path), 0666, tmp, what);
    write_all(fd.fd, contents.data(), contents.size(), tmp.path);
    if (::close(fd.release()) != 0)
        throw sys_error(what);
    commit_temp(tmp, path, false, what);
}

// -p, applied through an open descriptor so a path swapped after the copy can't
// redirect it. Follows cp -p: copy the owner and group where permitted, then the
// mode. A setuid bit is kept only if the owner was kept, and a setgid bit only if
// the group was kept. Otherwise root copying a user's setuid file would produce a
// root-owned setuid binary with user-chosen contents.
// fchmod() must come after fchown(), because a chown clears setuid/setgid.
// Returns an empty string on success, otherwise a warning.
std::string apply_preserved_attrs(int fd, const struct stat& src_st, const fs::path& dst) {
    bool uid_ok = false, gid_ok = false;
    if (::fchown(fd, src_st.st_uid, src_st.st_gid) == 0)
        uid_ok = gid_ok = true;
    else if (::fchown(fd, static_cast<uid_t>(-1), src_st.st_gid) == 0)
        gid_ok = true;  // A user can change the group to one they belong to.

    mode_t mode = src_st.st_mode & 07777;
    std::string dropped;
    if (!uid_ok && (mode & S_ISUID)) {
        mode &= ~S_ISUID;
        dropped = "setuid";
    }
    if (!gid_ok && (mode & S_ISGID)) {
        mode &= ~S_ISGID;
        dropped += dropped.empty() ? "setgid" : " and setgid";
    }

    if (::fchmod(fd, mode) != 0) {
        const int err = errno;
        // macOS and the BSDs refuse the sticky bit on files for non-root users
        // (EFTYPE). It grants nothing, so retry without it.
        if (!(mode & S_ISVTX) || ::fchmod(fd, mode & ~S_ISVTX) != 0)
            return "Cannot preserve permissions on " + dst.string() + ": " + std::generic_category().message(err);
    }

    if (!dropped.empty())
        return "Dropped " + dropped + " bit on " + dst.string() +
               ": the source's owner/group could not be preserved";
    return "";
}

} // namespace

std::string preserve_dir_attributes(const fs::path& src, const fs::path& dst, bool nofollow_dst) {
    struct stat src_st;
    if (::stat(src.c_str(), &src_st) != 0)
        return "Cannot preserve permissions on " + dst.string() + ": cannot stat " +
               src.string() + ": " + std::generic_category().message(errno);
    int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    if (nofollow_dst)
        flags |= O_NOFOLLOW;
    Fd fd(::open(dst.c_str(), flags));
    if (fd.fd < 0)
        return "Cannot preserve permissions on " + dst.string() + ": " + std::generic_category().message(errno);
    return apply_preserved_attrs(fd.fd, src_st, dst);
}

namespace {

// Reads, hashes and writes one block at a time. Used for files of one block or less.
void copy_serial(int in, int out, EVP_MD_CTX* ctx, size_t bufsize,
                 const fs::path& src, const fs::path& dst) {
    std::vector<char> buf(bufsize);
    while (const size_t n = read_some(in, buf, src)) {
        digest_update(ctx, buf.data(), n);
        write_all(out, buf.data(), n, dst);
    }
}

// Overlaps hashing with I/O: this thread reads each block and writes it, while
// a second thread hashes the same block. Blocks are hashed strictly in order,
// and a buffer is only reused once it has been both written and hashed.
// Returns false, having read nothing, if the hashing thread can't be started.
bool copy_pipelined(int in, int out, EVP_MD_CTX* ctx, const fs::path& src, const fs::path& dst) {
    std::vector<std::vector<char>> bufs(RING, std::vector<char>(BLOCK));
    std::array<size_t, RING> lens{};
    std::mutex m;
    std::condition_variable cv;
    size_t produced = 0, hashed = 0;  // blocks handed over / blocks hashed
    bool eof = false, stop = false;
    std::exception_ptr hash_error;

    std::thread hasher;
    try {
        hasher = std::thread([&] {
            try {
                for (;;) {
                    size_t i, n;
                    {
                        std::unique_lock<std::mutex> lk(m);
                        cv.wait(lk, [&] { return stop || eof || hashed < produced; });
                        if (stop || hashed == produced)
                            return;  // Aborted, or end of file and everything hashed.
                        i = hashed % RING;
                        n = lens[i];
                    }
                    digest_update(ctx, bufs[i].data(), n);
                    {
                        std::lock_guard<std::mutex> lk(m);
                        ++hashed;
                    }
                    cv.notify_all();
                }
            } catch (...) {
                {
                    std::lock_guard<std::mutex> lk(m);
                    hash_error = std::current_exception();
                    stop = true;
                }
                cv.notify_all();
            }
        });
    } catch (const std::system_error&) {
        return false;  // No thread available; the caller copies serially.
    }

    // Ends the hashing thread: after the last block, or at once on an error.
    auto finish = [&](bool abort) {
        {
            std::lock_guard<std::mutex> lk(m);
            (abort ? stop : eof) = true;
        }
        cv.notify_all();
        hasher.join();
    };

    try {
        for (size_t seq = 0;; ++seq) {
            const size_t i = seq % RING;
            {
                // Wait until the block that last used this buffer has been hashed.
                std::unique_lock<std::mutex> lk(m);
                cv.wait(lk, [&] { return stop || seq - hashed < RING; });
                if (stop)
                    break;  // The hashing thread failed; reported below.
            }
            const size_t n = read_some(in, bufs[i], src);
            if (n == 0)
                break;
            {
                std::lock_guard<std::mutex> lk(m);
                lens[i] = n;
                ++produced;
            }
            cv.notify_all();
            write_all(out, bufs[i].data(), n, dst);
        }
    } catch (...) {
        finish(true);
        throw;
    }
    finish(false);
    if (hash_error)
        std::rethrow_exception(hash_error);
    return true;
}

// Copies everything from in to out, hashing every byte read into ctx.
// size is the source's size when opened, used only to pick a strategy.
void copy_data(int in, int out, EVP_MD_CTX* ctx, off_t size,
               const fs::path& src, const fs::path& dst) {
    if (size > static_cast<off_t>(BLOCK) && copy_pipelined(in, out, ctx, src, dst))
        return;
    // Small file (or no thread available): one buffer, sized to the file so a
    // small file takes a single read.
    const size_t bufsize = size < static_cast<off_t>(BLOCK)
                               ? static_cast<size_t>(size) + 1
                               : BLOCK;
    copy_serial(in, out, ctx, bufsize, src, dst);
}

} // namespace

static std::string finalise_hex(EVP_MD_CTX* ctx) {
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    // A failure here used to yield an empty hash, which callers treat as "skipped".
    if (EVP_DigestFinal_ex(ctx, hash, &len) != 1)
        throw std::runtime_error("EVP_DigestFinal_ex failed");
    if (len != 32)
        throw std::runtime_error("unexpected SHA-256 digest length");

    // Sized for any digest, so a change of algorithm can't overflow it.
    char hex[2 * EVP_MAX_MD_SIZE + 1];
    for (unsigned int i = 0; i < len; ++i)
        snprintf(hex + i * 2, 3, "%02x", hash[i]);
    hex[len * 2] = '\0';
    return std::string(hex);
}

std::string sha256_file(const fs::path& path) {
    MdCtx ctx = new_sha256_ctx();

    struct stat st;
    Fd in = open_regular(path, st, "Cannot open: ");

    std::vector<char> buf(st.st_size < static_cast<off_t>(BLOCK)
                              ? static_cast<size_t>(st.st_size) + 1 : BLOCK);
    while (const size_t n = read_some(in.fd, buf, path))
        digest_update(ctx.get(), buf.data(), n);

    return finalise_hex(ctx.get());
}

CopyResult copy_and_sha256(const fs::path& src, const fs::path& dst, const CopyOptions& opts) {
    MdCtx ctx = new_sha256_ctx();

    // Checked on the open descriptor, so a path swapped for a device after the
    // caller's own check is still refused.
    struct stat src_st;
    Fd in = open_regular(src, src_st, "Cannot open source: ");

    // --- Work out where the data goes ---
    // A symlink at dst is followed, as cp does, unless nofollow_dst. A dangling
    // one is refused, as GNU cp does: following it would create a file wherever
    // it happens to point.
    fs::path target = dst;
    struct stat tst;
    bool exists = ::lstat(dst.c_str(), &tst) == 0;
    if (!exists && errno != ENOENT)
        throw sys_error("Cannot stat destination: " + dst.string());
    if (exists && S_ISLNK(tst.st_mode)) {
        if (opts.nofollow_dst)
            throw std::runtime_error("Destination " + dst.string() +
                                     " is a symlink; refusing to write through it");
        std::error_code ec;
        target = fs::canonical(dst, ec);
        if (ec)
            throw std::runtime_error("Not writing through dangling symlink " + dst.string());
        if (::lstat(target.c_str(), &tst) != 0)
            throw sys_error("Cannot stat destination: " + target.string());
    }
    if (exists && S_ISDIR(tst.st_mode))
        throw std::runtime_error("Cannot overwrite directory " + dst.string());
    // Refuse to copy a file onto itself (same path, hard link, or an alias such
    // as "dir/../file"), as cp does. The source is never truncated any more, so
    // a race here is harmless: the worst case replaces a file with its own bytes.
    if (exists && tst.st_dev == src_st.st_dev && tst.st_ino == src_st.st_ino)
        throw std::runtime_error("'" + src.string() + "' and '" + dst.string() +
                                 "' are the same file");

    CopyResult result;

    // --- Non-regular destination (a device or FIFO, e.g. /dev/null) ---
    // These can't be renamed over, so they're written in place. A source hash
    // mismatch can only be reported afterwards, not prevented.
    if (exists && !S_ISREG(tst.st_mode)) {
        Fd out(::open(target.c_str(), O_WRONLY | O_CLOEXEC));
        if (out.fd < 0)
            throw sys_error("Cannot open destination: " + dst.string());
        copy_data(in.fd, out.fd, ctx.get(), src_st.st_size, src, dst);
        if (::close(out.release()) != 0)
            throw sys_error("Write error to: " + dst.string());
        result.hash = finalise_hex(ctx.get());
        result.mismatch = !opts.expected_hash.empty() && result.hash != opts.expected_hash;
        result.committed = true;
        return result;
    }

    // --- Regular or new destination: temp file, then rename ---
    // The source is read once. Its hash is checked before the copy is moved into
    // place, so a source that fails its check (or changes mid-copy) never
    // replaces the destination, and a failed copy leaves the old file intact.
    //
    // The temp file starts with the source's permission bits (minus the umask,
    // as cp does), further limited to the old file's bits if it is replacing one,
    // so the copy is never more readable than intended, even briefly.
    mode_t create_mode = src_st.st_mode & 0777;
    if (exists && !opts.preserve)
        create_mode &= tst.st_mode;
    TempPath tmp;
    Fd out = create_temp_in(dir_of(target), create_mode, tmp,
                            "Cannot open destination: " + dst.string());

    copy_data(in.fd, out.fd, ctx.get(), src_st.st_size, src, dst);

    // Ownership and mode go on only after the contents are final.
    if (opts.preserve) {
        result.warning = apply_preserved_attrs(out.fd, src_st, dst);
    } else if (exists) {
        // A replaced file keeps its owner (where permitted) and mode, as cp's
        // in-place overwrite would. Its setuid/setgid bits are not carried
        // over onto the new contents.
        if (::fchown(out.fd, tst.st_uid, tst.st_gid) != 0 &&
            ::fchown(out.fd, static_cast<uid_t>(-1), tst.st_gid) != 0) {
            // Best effort: without privileges the copy belongs to whoever runs checkcp.
        }
        if (::fchmod(out.fd, tst.st_mode & 0777) != 0)
            throw sys_error("Cannot set permissions on " + dst.string());
    }

    // Some filesystems (NFS, for example) only report write errors at close().
    if (::close(out.release()) != 0)
        throw sys_error("Write error to: " + dst.string());

    result.hash = finalise_hex(ctx.get());
    result.mismatch = !opts.expected_hash.empty() && result.hash != opts.expected_hash;
    if (result.mismatch && !opts.allow_mismatch)
        return result;  // Not committed; TempPath removes the temp file.

    if (!commit_temp(tmp, target, opts.no_clobber, "Cannot write " + dst.string())) {
        result.skipped = true;
        return result;
    }
    result.committed = true;
    return result;
}

fs::path sidecar_path(const fs::path& file) {
    return fs::path(file.string() + ".sha256");
}

namespace {

// GNU sha256sum's escaping for awkward file names: a name containing a
// backslash, newline or carriage return is written with those escaped as
// \\, \n and \r, and the whole line starts with a backslash. Without this a
// file name containing a newline could add forged lines to a checksum file.
std::string sidecar_line(const std::string& hash, const std::string& name) {
    std::string escaped;
    bool needs = false;
    for (const char c : name) {
        switch (c) {
            case '\\': escaped += "\\\\"; needs = true; break;
            case '\n':  escaped += "\\n";  needs = true; break;
            case '\r':  escaped += "\\r";  needs = true; break;
            default:    escaped += c;
        }
    }
    return (needs ? "\\" : "") + hash + "  " + escaped + "\n";
}

bool is_hex64(const std::string& s) {
    if (s.size() != 64)
        return false;
    for (const char c : s)
        if (!std::isxdigit(static_cast<unsigned char>(c)))
            return false;
    return true;
}

std::string lower(std::string s) {
    for (char& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// Parses one sha256sum line: [\]<64 hex> then "  name" (text) or " *name"
// (binary). Returns false if the line isn't in that format.
bool parse_line(const std::string& line, std::string& hash, std::string& name) {
    size_t i = 0;
    const bool escaped = !line.empty() && line[0] == '\\';
    if (escaped)
        i = 1;
    if (line.size() < i + 64 + 2)
        return false;
    hash = line.substr(i, 64);
    if (!is_hex64(hash))
        return false;
    hash = lower(hash);
    i += 64;
    if (line[i] != ' ' || (line[i + 1] != ' ' && line[i + 1] != '*'))
        return false;
    const std::string raw = line.substr(i + 2);
    if (raw.empty())
        return false;
    if (!escaped) {
        name = raw;
        return true;
    }
    name.clear();
    for (size_t k = 0; k < raw.size(); ++k) {
        if (raw[k] != '\\') {
            name += raw[k];
            continue;
        }
        if (++k == raw.size())
            return false;
        switch (raw[k]) {
            case '\\': name += '\\'; break;
            case 'n':  name += '\n'; break;
            case 'r':  name += '\r'; break;
            default:   return false;
        }
    }
    return true;
}

} // namespace

std::string read_sidecar(const fs::path& sidecar) {
    std::ifstream f(sidecar);
    if (!f)
        return "";
    std::string line, hash, name;
    if (!std::getline(f, line))
        return "";
    if (!line.empty() && line.back() == '\r')
        line.pop_back();  // Tolerate CRLF line endings.
    return parse_line(line, hash, name) ? hash : "";
}

bool read_manifest(const fs::path& manifest,
                   std::vector<std::pair<std::string, std::string>>& entries,
                   std::string& error) {
    entries.clear();
    std::ifstream f(manifest);
    if (!f) {
        error = "cannot read " + manifest.string();
        return false;
    }
    std::string line, hash, name;
    for (size_t lineno = 1; std::getline(f, line); ++lineno) {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.empty())
            continue;
        if (!parse_line(line, hash, name)) {
            error = manifest.string() + " line " + std::to_string(lineno) + " is malformed";
            return false;
        }
        entries.emplace_back(name, hash);
    }
    if (f.bad()) {
        error = "read error on " + manifest.string();
        return false;
    }
    return true;
}

void write_sidecar(const fs::path& sidecar,
                   const std::string& hash,
                   const fs::path& file) {
    write_file_atomic(sidecar, sidecar_line(hash, file.filename().string()));
}

std::string update_manifest(const fs::path& manifest,
                            const std::vector<std::pair<fs::path, std::string>>& updates,
                            bool primary) {
    const fs::path dir = dir_of(manifest);
    std::error_code ec;
    const bool exists = fs::exists(fs::symlink_status(manifest, ec));
    if (!exists && (!primary || updates.empty()))
        return "";

    std::vector<std::pair<std::string, std::string>> rows;
    std::string warning;
    if (exists) {
        std::string err;
        if (!read_manifest(manifest, rows, err)) {
            if (!primary)
                return "Not updating " + manifest.string() + ": " + err;
            warning = "Existing " + manifest.string() + " could not be read (" + err +
                      "); rewritten with this copy's files only";
            rows.clear();
        }
    }

    // Existing lines, in file order, keyed by normalised relative path.
    std::vector<std::pair<std::string, std::string>> out;
    std::map<std::string, size_t> index;
    bool changed = !warning.empty();
    for (const auto& [name, hash] : rows) {
        const fs::path rel = fs::path(name).lexically_normal();
        const std::string key = rel.string();
        bool keep = !rel.empty() && !rel.is_absolute() && *rel.begin() != ".." &&
                    index.count(key) == 0;
        if (keep && primary) {
            // Prune: keep a line only while its file is still a regular file here.
            struct stat st;
            keep = ::lstat((dir / rel).c_str(), &st) == 0 && S_ISREG(st.st_mode);
        }
        if (!keep) {
            changed = true;
            continue;
        }
        index.emplace(key, out.size());
        out.emplace_back(key, hash);
    }

    // This copy's files: update their lines, and (primary only) add new ones.
    bool updated = false;
    for (const auto& [rel, hash] : updates) {
        const std::string key = rel.lexically_normal().string();
        const auto it = index.find(key);
        if (it != index.end()) {
            if (out[it->second].second != hash) {
                out[it->second].second = hash;
                updated = changed = true;
            }
        } else if (primary) {
            index.emplace(key, out.size());
            out.emplace_back(key, hash);
            changed = true;
        }
    }

    // A secondary record is rewritten only if one of its lines actually changed.
    if (primary ? !changed : !updated)
        return warning;

    std::string text;
    for (const auto& [key, hash] : out)
        text += sidecar_line(hash, key);
    write_file_atomic(manifest, text);
    return warning;
}

std::string refresh_sidecar(const fs::path& file, const std::string& hash) {
    const fs::path sc = sidecar_path(file);
    std::error_code ec;
    if (!fs::exists(fs::symlink_status(sc, ec)))
        return "";
    std::vector<std::pair<std::string, std::string>> rows;
    std::string err;
    // Only a file that is clearly this file's sidecar (one line, naming it) is touched.
    if (!read_manifest(sc, rows, err) || rows.size() != 1 ||
        rows[0].first != file.filename().string() || rows[0].second == hash)
        return "";
    write_sidecar(sc, hash, file);
    return "";
}
