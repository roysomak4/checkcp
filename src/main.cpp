#include "checksum.h"

#include <algorithm>
#include <cstdlib>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <mutex>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

struct Options {
    bool verbose    = false;
    bool preserve   = false;
    bool no_clobber = false;
    bool recursive  = false;
    bool force      = false;  // copy a source even if it fails its .sha256 check
    unsigned jobs   = 4;      // files copied at once with -r
};

static void print_usage() {
    std::cerr <<
        "Usage: checkcp [OPTIONS] SOURCE DEST\n"
        "       checkcp [OPTIONS] SOURCE... DIRECTORY\n"
        "\n"
        "A drop-in replacement for cp that maintains SHA-256 integrity sidecars.\n"
        "Single file: a '<file>.sha256' sidecar is written alongside the destination.\n"
        "Multiple files or directory: a single 'checksums.sha256' is written in the\n"
        "destination directory, compatible with 'sha256sum -c checksums.sha256'.\n"
        "A source whose '.sha256' sidecar does not match is not copied (see --force).\n"
        "With -r, any 'checksums.sha256' in the source tree is checked the same way,\n"
        "and a file it lists that is missing from the tree is an error.\n"
        "\n"
        "Options:\n"
        "  -r, -R, --recursive  Copy directories recursively\n"
        "  -v, --verbose        Report each file copied\n"
        "  -p, --preserve       Preserve mode, owner and group where permitted; setuid/setgid\n"
        "                       bits are dropped if the owner/group cannot be kept\n"
        "  -n, --no-clobber     Do not overwrite existing destination files\n"
        "  -j, --jobs N         Copy up to N files at once with -r or several sources\n"
        "                       (default 4; use 1 for spinning disks)\n"
        "      --force          Copy a source even if it fails its .sha256 check; the\n"
        "                       destination's sidecar then records the current content\n"
        "      --verify FILE    Verify FILE against its .sha256 sidecar and exit\n"
        "  -h, --help           Show this help\n"
        "\n"
        "Exit status: 0 if every file was copied and its checksum written (warnings\n"
        "may still be printed), 1 if anything failed.\n";
}

static int verify_file(const fs::path& file) {
    std::error_code ec;
    if (!fs::exists(file, ec)) {
        std::cerr << "checkcp: " << file << ": No such file or directory\n";
        return 1;
    }
    const fs::path sc = sidecar_path(file);
    if (!fs::exists(sc, ec)) {
        std::cerr << "checkcp: No sidecar found: " << sc << "\n";
        return 1;
    }
    const std::string stored = read_sidecar(sc);
    if (stored.empty()) {
        std::cerr << "checkcp: Sidecar is missing or malformed: " << sc << "\n";
        return 1;
    }
    std::string actual;
    try {
        actual = sha256_file(file);
    } catch (const std::exception& e) {
        std::cerr << "checkcp: " << e.what() << "\n";
        return 1;
    }
    if (actual == stored) {
        std::cout << file.filename().string() << ": OK\n";
        return 0;
    }
    std::cerr << file.filename().string() << ": FAILED\n"
              << "  Stored:   " << stored << "\n"
              << "  Computed: " << actual << "\n";
    return 1;
}

// What a source file is expected to hash to, and where that came from.
struct Expected {
    std::string hash;     // empty: nothing recorded
    std::string from;     // the sidecar or manifest the hash came from
    std::string problem;  // non-empty: a record exists but can't be used
};

// Looks up the hash recorded in src's '<src>.sha256' sidecar, if it has one.
// The source is not read here: the hash is checked during the copy, which reads
// it once, so the verified bytes are the bytes that get copied. A sidecar that
// exists but is malformed or unreadable is a problem, not "nothing recorded",
// otherwise corrupting it would bypass the check.
static Expected sidecar_expectation(const fs::path& src) {
    Expected e;
    const fs::path src_sc = sidecar_path(src);
    std::error_code ec;
    if (!fs::exists(src_sc, ec))
        return e;
    e.from = src_sc.string();
    e.hash = read_sidecar(src_sc);
    if (e.hash.empty())
        e.problem = "sidecar " + e.from + " is unreadable or malformed";
    return e;
}

// Reports a source that failed its integrity check. Without --force it is an
// error and the caller must not copy (the caller counts the error); with
// --force it is a warning. Returns true if the caller may go ahead.
// Messages go to log, so a parallel copy can print each file's messages together.
static bool integrity_failure(const std::string& what, const std::string& detail,
                              const std::string& refused_note, const Options& opts,
                              int& warnings, std::ostream& log = std::cerr) {
    if (opts.force) {
        log << "checkcp: WARNING: Source integrity FAILED: " << what << "\n" << detail
                  << "checkcp:   Continuing anyway (--force); the destination's checksums "
                     "record the current content.\n";
        ++warnings;
        return true;
    }
    log << "checkcp: ERROR: Source integrity FAILED: " << what << "\n" << detail
              << "checkcp:   " << refused_note << " Use --force to copy it anyway.\n";
    return false;
}

// Core copy: honour no-clobber, verify source, copy + hash. No sidecar is written.
// Returns true on success or skip; false on hard error.
// out_hash is set to the hash of the copied data, or empty if the file was skipped.
// nofollow_dst: refuse to write through a symlink at dst (used by recursive copies).
// given: the expected hash from a directory's checksums.sha256; if null, the
// source's own '<src>.sha256' sidecar is used.
// Messages go to log (see integrity_failure).
static bool copy_file_core(const fs::path& src, const fs::path& dst,
                            const Options& opts, int& warnings, int& copied,
                            std::string& out_hash, bool nofollow_dst = false,
                            const Expected* given = nullptr, std::ostream& log = std::cerr) {
    out_hash.clear();
    std::error_code ec;

    // --- 1. Honour no-clobber (first, so a skipped file isn't hashed or refused) ---
    if (opts.no_clobber && fs::exists(dst, ec)) {
        if (opts.verbose)
            log << "checkcp: Skipping (no-clobber): " << dst << "\n";
        return true;
    }

    // --- 2. Look up the source's recorded hash (checked during the copy) ---
    Expected exp = given ? *given : sidecar_expectation(src);
    if (!exp.from.empty() && opts.verbose)
        log << "checkcp: Verifying source: " << src << " against " << exp.from << "\n";
    if (!exp.problem.empty()) {
        if (!integrity_failure(src.string() + ": " + exp.problem, "", "Not copied.", opts, warnings,
                               log))
            return false;
        exp.hash.clear();
    }
    const std::string& expected = exp.hash;

    // --- 3. Record existing destination hash before overwrite ---
    const fs::path dst_sc = sidecar_path(dst);
    const std::string prev_hash =
        (fs::exists(dst, ec) && fs::exists(dst_sc, ec)) ? read_sidecar(dst_sc) : "";

    if (opts.verbose)
        log << "checkcp: " << src.string() << " -> " << dst.string() << "\n";

    // --- 4. Copy + hash in one read; the copy is committed only if the hash matches ---
    CopyResult r;
    try {
        CopyOptions copts;
        copts.nofollow_dst   = nofollow_dst;
        copts.preserve       = opts.preserve;
        copts.no_clobber     = opts.no_clobber;
        copts.expected_hash  = expected;
        copts.allow_mismatch = opts.force;
        r = copy_and_sha256(src, dst, copts);
    } catch (const std::exception& e) {
        log << "checkcp: ERROR: " << e.what() << "\n";
        return false;
    }

    if (r.skipped) {  // -n: dst appeared after the check above; it was not replaced.
        if (opts.verbose)
            log << "checkcp: Skipping (no-clobber): " << dst << "\n";
        return true;
    }

    if (r.mismatch) {
        const std::string head = "Source integrity FAILED: \"" + src.string() +
                                 "\": content does not match " + exp.from;
        const std::string detail = "checkcp:   Stored:   " + expected + "\n"
                                   "checkcp:   Computed: " + r.hash + "\n";
        if (!r.committed) {
            log << "checkcp: ERROR: " << head << "\n" << detail
                      << "checkcp:   Not copied; " << dst << " left unchanged. "
                         "Use --force to copy it anyway.\n";
            return false;
        }
        if (!opts.force) {
            // Only possible for a non-regular destination, which is written in place.
            log << "checkcp: ERROR: " << head << "\n" << detail
                      << "checkcp:   The data was already written to " << dst
                      << " (not a regular file, so it could not be held back).\n";
            return false;
        }
        log << "checkcp: WARNING: " << head << "\n" << detail
                  << "checkcp:   Copied anyway (--force); the destination's sidecar records "
                     "the current content.\n";
        ++warnings;
    } else if (!expected.empty() && opts.verbose) {
        log << "checkcp: Source OK: " << src << "\n";
    }

    out_hash = r.hash;
    const std::string& preserve_warning = r.warning;

    // --- 5. Warn if destination content changed ---
    if (!prev_hash.empty() && prev_hash != out_hash) {
        log << "checkcp: WARNING: Destination replaced with different content: " << dst << "\n"
                  << "checkcp:   Previous: " << prev_hash << "\n"
                  << "checkcp:   New:      " << out_hash << "\n";
        ++warnings;
    }

    // --- 6. Report anything -p could not apply ---
    if (!preserve_warning.empty()) {
        log << "checkcp: WARNING: " << preserve_warning << "\n";
        ++warnings;
    }

    ++copied;
    return true;
}

// Writes the checksums file a copy owns, merging with what is already there.
// A failure is an error: copied files would be left without checksums.
static void write_primary_manifest(const fs::path& manifest,
                                   const std::vector<std::pair<fs::path, std::string>>& entries,
                                   int& warnings, int& errors) {
    try {
        const std::string w = update_manifest(manifest, entries, true);
        if (!w.empty()) {
            std::cerr << "checkcp: WARNING: " << w << "\n";
            ++warnings;
        }
    } catch (const std::exception& e) {
        std::cerr << "checkcp: ERROR: " << e.what() << "\n";
        ++errors;
    }
}

// Brings other checksum records of copied files up to date (left by earlier
// copies), so none of them is left recording old content. Failures are warnings.
static void refresh_secondary(const fs::path& manifest,
                              const std::vector<std::pair<fs::path, std::string>>& updates,
                              int& warnings) {
    std::string w;
    try {
        w = update_manifest(manifest, updates, false);
    } catch (const std::exception& e) {
        w = e.what();
    }
    if (!w.empty()) {
        std::cerr << "checkcp: WARNING: " << w << "\n";
        ++warnings;
    }
}

static void refresh_sidecar_of(const fs::path& file, const std::string& hash, int& warnings) {
    std::string w;
    try {
        w = refresh_sidecar(file, hash);
    } catch (const std::exception& e) {
        w = e.what();
    }
    if (!w.empty()) {
        std::cerr << "checkcp: WARNING: " << w << "\n";
        ++warnings;
    }
}

// Single-file copy with a per-file '<dest>.sha256' sidecar.
static bool copy_with_integrity(const fs::path& src, const fs::path& dst,
                                 const Options& opts, int& warnings, int& copied) {
    std::string hash;
    if (!copy_file_core(src, dst, opts, warnings, copied, hash))
        return false;
    if (!hash.empty()) {
        try {
            write_sidecar(sidecar_path(dst), hash, dst);
        } catch (const std::exception& e) {
            // The copy has no checksum, which is the point of checkcp: a failure.
            std::cerr << "checkcp: ERROR: " << e.what() << "\n";
            return false;
        }
        // If an earlier multi-file copy listed this file in the folder's
        // checksums.sha256, update that line too.
        const fs::path dir = dst.has_parent_path() ? dst.parent_path() : fs::path(".");
        refresh_secondary(dir / "checksums.sha256", {{dst.filename(), hash}}, warnings);
    }
    return true;
}

// True if p itself is a symlink (the link is not followed).
static bool is_symlink_nofollow(const fs::path& p) {
    std::error_code ec;
    return fs::is_symlink(fs::symlink_status(p, ec));
}

// Recreate the symlink src at dst, as cp -R does, without following it.
// Symlinks are not hashed and are not listed in checksums.sha256.
static bool copy_symlink_entry(const fs::path& src, const fs::path& dst, const Options& opts) {
    std::error_code ec;
    const fs::path target = fs::read_symlink(src, ec);
    if (ec) {
        std::cerr << "checkcp: ERROR: Cannot read symlink " << src << ": " << ec.message() << "\n";
        return false;
    }

    std::error_code st_ec;
    const fs::file_status st = fs::symlink_status(dst, st_ec);
    if (fs::exists(st)) {
        if (opts.no_clobber) {
            if (opts.verbose)
                std::cerr << "checkcp: Skipping (no-clobber): " << dst << "\n";
            return true;
        }
        if (fs::is_directory(st)) {
            std::cerr << "checkcp: ERROR: Cannot overwrite directory " << dst
                      << " with symlink " << src << "\n";
            return false;
        }
        // Removes a file or an old link itself; never follows it.
        fs::remove(dst, ec);
        if (ec) {
            std::cerr << "checkcp: ERROR: Cannot replace " << dst << ": " << ec.message() << "\n";
            return false;
        }
    }

    fs::create_symlink(target, dst, ec);
    if (ec) {
        std::cerr << "checkcp: ERROR: Cannot create symlink " << dst << ": " << ec.message() << "\n";
        return false;
    }
    if (opts.verbose)
        std::cerr << "checkcp: " << src.string() << " -> " << dst.string()
                  << " (symlink to " << target << ")\n";
    return true;
}

static void warn_preserve_dir(const fs::path& src, const fs::path& dst, bool nofollow_dst,
                              int& warnings) {
    const std::string w = preserve_dir_attributes(src, dst, nofollow_dst);
    if (!w.empty()) {
        std::cerr << "checkcp: WARNING: " << w << "\n";
        ++warnings;
    }
}

// Runs tasks on a few worker threads. With no workers (jobs = 1, or if no
// thread can be started) each task runs immediately on the calling thread.
class WorkerPool {
public:
    explicit WorkerPool(unsigned workers) {
        try {
            for (unsigned i = 0; i < workers; ++i)
                threads_.emplace_back([this] { run(); });
        } catch (const std::system_error&) {
            // Fewer threads than asked for; with none, tasks run inline.
        }
    }
    ~WorkerPool() { finish(); }
    WorkerPool(const WorkerPool&) = delete;
    WorkerPool& operator=(const WorkerPool&) = delete;

    // Queues a task. Blocks while the queue is full, so a huge tree isn't
    // queued all at once.
    void submit(std::function<void()> task) {
        if (threads_.empty()) {
            task();
            return;
        }
        {
            std::unique_lock<std::mutex> lk(m_);
            space_.wait(lk, [&] { return queue_.size() < 2 * threads_.size(); });
            queue_.push_back(std::move(task));
        }
        ready_.notify_one();
    }

    // Runs every queued task to completion, then stops the workers.
    void finish() {
        {
            std::lock_guard<std::mutex> lk(m_);
            closing_ = true;
        }
        ready_.notify_all();
        for (auto& t : threads_)
            t.join();
        threads_.clear();
    }

private:
    void run() {
        for (;;) {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lk(m_);
                ready_.wait(lk, [&] { return closing_ || !queue_.empty(); });
                if (queue_.empty())
                    return;  // Closing, and nothing left to do.
                task = std::move(queue_.front());
                queue_.pop_front();
            }
            space_.notify_one();
            task();
        }
    }

    std::vector<std::thread> threads_;
    std::deque<std::function<void()>> queue_;
    std::mutex m_;
    std::condition_variable ready_, space_;
    bool closing_ = false;
};

// The outcome of one file copied by a worker. Only the main thread prints
// and updates the shared counters, from these, so output from parallel copies
// never interleaves.
struct FileResult {
    fs::path rel;
    std::string hash;
    std::string log;
    bool ok = false;
    int warnings = 0;
    int copied = 0;
};

// Copies files on a WorkerPool (opts.jobs at once). Only the owning thread
// prints and updates the shared counters, from each file's FileResult, so
// output from parallel copies never interleaves.
class FileCopier {
public:
    FileCopier(const Options& opts, int& warnings, int& errors, int& copied)
        : opts_(opts), warnings_(warnings), errors_(errors), copied_(copied),
          pool_(opts.jobs > 1 ? opts.jobs : 0) {}

    // Queues a copy of src to dst; its hash will be recorded under rel.
    // expected: the hash from a checksums.sha256, or null to use src's own sidecar.
    void add(const fs::path& src, const fs::path& dst, const fs::path& rel,
             bool nofollow_dst, const Expected* expected) {
        results_.push_back(std::make_unique<FileResult>());
        FileResult* r = results_.back().get();
        r->rel = rel;
        const bool has_expected = expected != nullptr;
        const Expected exp = has_expected ? *expected : Expected{};
        pool_.submit([this, r, src, dst, nofollow_dst, exp, has_expected] {
            std::ostringstream log;
            try {
                r->ok = copy_file_core(src, dst, opts_, r->warnings, r->copied, r->hash,
                                       nofollow_dst, has_expected ? &exp : nullptr, log);
            } catch (const std::exception& e) {
                log << "checkcp: ERROR: " << src << ": " << e.what() << "\n";
                r->ok = false;
            }
            r->log = log.str();
            std::lock_guard<std::mutex> lk(done_mutex_);
            done_.push_back(r);
        });
    }

    // Prints and counts the copies that have finished since the last call.
    void report() {
        std::vector<FileResult*> batch;
        {
            std::lock_guard<std::mutex> lk(done_mutex_);
            batch.swap(done_);
        }
        for (FileResult* r : batch) {
            std::cerr << r->log;
            warnings_ += r->warnings;
            copied_ += r->copied;
            if (!r->ok)
                ++errors_;
        }
    }

    // Waits for every copy and reports it. Returns (rel, hash) for each file
    // copied, in the order they were added, whatever order they finished in.
    std::vector<std::pair<fs::path, std::string>> finish() {
        pool_.finish();
        report();
        std::vector<std::pair<fs::path, std::string>> entries;
        for (const auto& r : results_)
            if (r->ok && !r->hash.empty())
                entries.emplace_back(r->rel, r->hash);
        return entries;
    }

private:
    const Options& opts_;
    int& warnings_;
    int& errors_;
    int& copied_;
    std::vector<std::unique_ptr<FileResult>> results_;
    std::mutex done_mutex_;
    std::vector<FileResult*> done_;  // finished, not yet reported
    WorkerPool pool_;  // Last, so it is destroyed (and joined) first.
};

// Hashes listed in the checksums.sha256 files of a source tree, keyed by path
// relative to the top of the tree.
struct ManifestEntry {
    std::string hash;
    std::string from;       // the manifest(s) listing it
    bool conflict = false;  // two manifests disagree
    bool seen     = false;  // the file was found in the source tree
};
using Manifest = std::map<std::string, ManifestEntry>;

// Loads dir/checksums.sha256, if there is one, into m. rel_dir is dir's path
// relative to the top of the tree. Returns false, with problem set, if the
// manifest exists but can't be used.
static bool load_manifest(const fs::path& dir, const fs::path& rel_dir, Manifest& m,
                          std::string& problem) {
    const fs::path mf = dir / "checksums.sha256";
    std::error_code ec;
    if (!fs::exists(mf, ec))
        return true;
    std::vector<std::pair<std::string, std::string>> rows;
    if (!read_manifest(mf, rows, problem))
        return false;
    for (const auto& [name, hash] : rows) {
        const std::string key = (rel_dir / name).lexically_normal().string();
        auto [it, inserted] = m.try_emplace(key, ManifestEntry{hash, mf.string()});
        if (!inserted && it->second.hash != hash) {
            it->second.conflict = true;
            it->second.from += " and " + mf.string();
        }
    }
    return true;
}

// True if p is base itself or lies inside it, once symlinks and ".." are resolved.
static bool is_within(const fs::path& p, const fs::path& base) {
    std::error_code ec1, ec2;
    const fs::path cp = fs::weakly_canonical(p, ec1);
    const fs::path cb = fs::canonical(base, ec2);
    if (ec1 || ec2)
        return false;
    return std::mismatch(cb.begin(), cb.end(), cp.begin(), cp.end()).first == cb.end();
}

// Recursively copy src_dir into dst_dir and write a single 'checksums.sha256'
// in dst_dir listing every copied file with its relative path.
// Any checksums.sha256 in the source tree is checked: listed files must match
// and must all be present. Those manifests, and '<name>.sha256' sidecars of
// files in the tree, are not copied; the destination's checksums.sha256 covers
// everything. Other files whose names end in .sha256 are copied as usual.
// Symlinks in the source tree are recreated as symlinks, never followed. Existing
// symlinks inside the destination tree are never written through.
static void copy_dir_recursive(const fs::path& src_dir, const fs::path& dst_dir,
                                const Options& opts, int& warnings, int& errors, int& copied) {
    Manifest manifest;
    std::vector<std::string> refused_dirs;  // subtrees not copied, already reported

    std::string problem;
    if (!load_manifest(src_dir, fs::path(), manifest, problem) &&
        !integrity_failure(problem, "", "Directory " + src_dir.string() + " not copied.",
                           opts, warnings)) {
        ++errors;
        return;
    }

    std::error_code ec;
    fs::create_directories(dst_dir, ec);
    if (ec) {
        std::cerr << "checkcp: ERROR: Cannot create directory " << dst_dir
                  << ": " << ec.message() << "\n";
        ++errors;
        return;
    }

    // dst_dir was named by the user, so a symlink there is followed.
    if (opts.preserve)
        warn_preserve_dir(src_dir, dst_dir, false, warnings);

    // File copies run in parallel. Their results are kept in the order the
    // files were found, so checksums.sha256 lists them in that order.
    FileCopier copier(opts, warnings, errors, copied);

    // Handles one entry. Returns false if the iterator must not descend into it.
    auto handle = [&](const fs::directory_entry& entry) -> bool {
        const fs::path& src_entry = entry.path();

        // Build the destination path lexically. fs::relative() resolves symlinks,
        // so a link in the source tree could map to a path outside dst_dir.
        const fs::path rel = src_entry.lexically_relative(src_dir);
        if (rel.empty() || rel.is_absolute() || *rel.begin() == "..") {
            std::cerr << "checkcp: ERROR: Refusing to copy " << src_entry
                      << ": its path would fall outside " << dst_dir << "\n";
            ++errors;
            return false;
        }
        const fs::path dst_entry = dst_dir / rel;

        // symlink_status: is_directory() and is_regular_file() would follow a link.
        std::error_code sec;
        const fs::file_status st = entry.symlink_status(sec);
        if (sec) {
            std::cerr << "checkcp: ERROR: Cannot stat " << src_entry << ": " << sec.message() << "\n";
            ++errors;
            return false;
        }

        if (fs::is_symlink(st)) {
            if (!copy_symlink_entry(src_entry, dst_entry, opts))
                ++errors;
            return false;
        }

        if (fs::is_regular_file(st)) {
            const std::string name = src_entry.filename().string();
            // Manifests were checked when their directory was entered.
            if (name == "checksums.sha256")
                return false;
            // A '<name>.sha256' sidecar of a file in the tree.
            if (src_entry.extension() == ".sha256") {
                const fs::path base = src_entry.parent_path() / name.substr(0, name.size() - 7);
                if (fs::exists(fs::symlink_status(base, sec))) {
                    auto m = manifest.find(rel.string());
                    if (m != manifest.end())
                        m->second.seen = true;
                    return false;
                }
            }
        }

        // A symlink already at the destination (planted, or left by an earlier copy)
        // would redirect writes outside dst_dir. Refuse rather than follow it.
        if (is_symlink_nofollow(dst_entry)) {
            std::cerr << "checkcp: ERROR: Destination " << dst_entry
                      << " is a symlink; refusing to write through it\n";
            ++errors;
            return false;
        }

        if (fs::is_directory(st)) {
            std::string why;
            if (!load_manifest(src_entry, rel, manifest, why) &&
                !integrity_failure(why, "", "Directory " + src_entry.string() + " not copied.",
                                   opts, warnings)) {
                ++errors;
                refused_dirs.push_back(rel.string());
                return false;
            }
            fs::create_directories(dst_entry, sec);
            if (sec) {
                std::cerr << "checkcp: ERROR: Cannot create directory " << dst_entry
                          << ": " << sec.message() << "\n";
                ++errors;
                refused_dirs.push_back(rel.string());
                return false;
            }
            if (opts.preserve)
                warn_preserve_dir(src_entry, dst_entry, true, warnings);
            return true;
        }

        if (fs::is_regular_file(st)) {
            Expected exp;
            bool has_expected = false;
            auto m = manifest.find(rel.string());
            if (m != manifest.end()) {
                m->second.seen = true;
                exp.hash = m->second.hash;
                exp.from = m->second.from;
                if (m->second.conflict)
                    exp.problem = "conflicting hashes in " + m->second.from;
                has_expected = true;
            }
            copier.add(src_entry, dst_entry, rel, true, has_expected ? &exp : nullptr);
            return false;
        }

        // FIFOs, sockets and devices: reading them could block or never end.
        std::cerr << "checkcp: WARNING: Skipping " << src_entry << ": not a regular file, "
                     "directory or symlink\n";
        ++warnings;
        return false;
    };

    // Non-throwing iteration: an unreadable directory mid-walk is reported, not a crash.
    fs::recursive_directory_iterator it(src_dir, fs::directory_options::skip_permission_denied, ec);
    const fs::recursive_directory_iterator end;
    if (ec) {
        std::cerr << "checkcp: ERROR: Cannot read directory " << src_dir << ": " << ec.message() << "\n";
        ++errors;
    }
    while (!ec && it != end) {
        if (!handle(*it))
            it.disable_recursion_pending();
        copier.report();
        it.increment(ec);
        if (ec) {
            std::cerr << "checkcp: ERROR: Cannot read directory under " << src_dir << ": "
                      << ec.message() << "; stopping here\n";
            ++errors;
        }
    }

    const std::vector<std::pair<fs::path, std::string>> entries = copier.finish();

    // A file listed in a manifest but no longer in the tree is an integrity
    // failure too: deleting a file mustn't go unnoticed.
    for (const auto& kv : manifest) {
        const std::string& key = kv.first;
        const ManifestEntry& me = kv.second;
        if (me.seen)
            continue;
        const bool under_refused = std::any_of(refused_dirs.begin(), refused_dirs.end(),
            [&](const std::string& d) { return key.compare(0, d.size() + 1, d + "/") == 0; });
        if (under_refused)
            continue;  // Already reported.
        const std::string what = "\"" + key + "\" is listed in " + me.from +
                                 " but is missing from the source (or is not a regular file)";
        if (opts.force) {
            std::cerr << "checkcp: WARNING: Source integrity FAILED: " << what << "\n";
            ++warnings;
        } else {
            std::cerr << "checkcp: ERROR: Source integrity FAILED: " << what << "\n";
            ++errors;
        }
    }

    if (!entries.empty()) {
        write_primary_manifest(dst_dir / "checksums.sha256", entries, warnings, errors);

        // Earlier copies may have left other records for these files: a
        // '<file>.sha256' next to one, or a checksums.sha256 in a subdirectory.
        // Collect the updates per subdirectory so each file is rewritten once.
        std::map<fs::path, std::vector<std::pair<fs::path, std::string>>> nested;
        for (const auto& [rel, hash] : entries) {
            refresh_sidecar_of(dst_dir / rel, hash, warnings);
            fs::path sub = rel.parent_path();
            fs::path tail = rel.filename();
            while (!sub.empty()) {
                nested[dst_dir / sub / "checksums.sha256"].emplace_back(tail, hash);
                tail = sub.filename() / tail;
                sub = sub.parent_path();
            }
        }
        for (const auto& [mf, updates] : nested)
            refresh_secondary(mf, updates, warnings);
    }
}

static int run(int argc, char* argv[]) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    Options opts;
    std::vector<fs::path> positional;
    bool verify_mode = false;
    fs::path verify_target;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];

        if (arg == "--help" || arg == "-h") {
            print_usage();
            return 0;
        } else if (arg == "--verify") {
            if (i + 1 >= argc) {
                std::cerr << "checkcp: --verify requires a file argument\n";
                return 1;
            }
            verify_mode   = true;
            verify_target = argv[++i];
        } else if (arg == "--verbose") {
            opts.verbose = true;
        } else if (arg == "--preserve") {
            opts.preserve = true;
        } else if (arg == "--no-clobber") {
            opts.no_clobber = true;
        } else if (arg == "--recursive") {
            opts.recursive = true;
        } else if (arg == "--force") {
            opts.force = true;
        } else if (arg == "--jobs" || arg == "-j" || arg.rfind("--jobs=", 0) == 0 ||
                   (arg.size() > 2 && arg.compare(0, 2, "-j") == 0)) {
            std::string value;
            if (arg == "--jobs" || arg == "-j") {
                if (i + 1 >= argc) {
                    std::cerr << "checkcp: " << arg << " requires a number\n";
                    return 1;
                }
                value = argv[++i];
            } else {
                value = arg.substr(arg[1] == 'j' ? 2 : 7);
            }
            char* endp = nullptr;
            const long n = std::strtol(value.c_str(), &endp, 10);
            if (value.empty() || *endp != '\0' || n < 1 || n > 64) {
                std::cerr << "checkcp: Invalid job count '" << value << "' (1-64)\n";
                return 1;
            }
            opts.jobs = static_cast<unsigned>(n);
        } else if (arg.size() > 1 && arg[0] == '-' && arg[1] != '-') {
            // Combined short flags: -rv, -rp, etc.
            for (size_t j = 1; j < arg.size(); ++j) {
                switch (arg[j]) {
                    case 'v': opts.verbose    = true; break;
                    case 'p': opts.preserve   = true; break;
                    case 'n': opts.no_clobber = true; break;
                    case 'r': opts.recursive  = true; break;
                    case 'R': opts.recursive  = true; break;
                    default:
                        std::cerr << "checkcp: Unknown option: -" << arg[j] << "\n";
                        return 1;
                }
            }
        } else {
            positional.emplace_back(arg);
        }
    }

    if (verify_mode)
        return verify_file(verify_target);

    if (positional.size() < 2) {
        std::cerr << "checkcp: Missing source or destination operand\n";
        print_usage();
        return 1;
    }

    fs::path dest = positional.back();
    positional.pop_back();
    const std::vector<fs::path>& sources = positional;

    std::error_code dest_ec;
    const bool dest_is_dir = fs::is_directory(dest, dest_ec);
    if (sources.size() > 1 && !dest_is_dir) {
        std::cerr << "checkcp: Target '" << dest
                  << "' is not a directory (required when copying multiple files)\n";
        return 1;
    }

    int warnings = 0;
    int errors   = 0;
    int copied   = 0;

    // When copying multiple source files into a directory, collect hashes for a
    // single checksums.sha256. Directory sources handle their own sidecar via
    // copy_dir_recursive. Single-file copies use a per-file sidecar.
    const bool use_shared_sidecar = (sources.size() > 1);
    std::vector<std::pair<fs::path, std::string>> shared_entries;

    // In a multi-file copy, loose files are copied in parallel. Before a
    // directory source, the files queued so far are finished, so no more than
    // opts.jobs files are ever copied at once.
    std::unique_ptr<FileCopier> loose;
    auto finish_loose = [&] {
        if (!loose)
            return;
        for (auto& e : loose->finish())
            shared_entries.push_back(std::move(e));
        loose.reset();
    };

    // Two sources with the same name would land on the same destination; the
    // second would silently replace the first (or, in parallel, race with it).
    std::set<fs::path> just_created;

    for (const auto& src : sources) {
        std::error_code ec;
        const fs::file_status st = fs::status(src, ec);
        if (!fs::exists(st)) {
            std::cerr << "checkcp: " << src << ": "
                      << (ec ? ec.message() : "No such file or directory") << "\n";
            ++errors;
            continue;
        }

        const fs::path planned = dest_is_dir ? (dest / src.filename()).lexically_normal() : dest;
        if (use_shared_sidecar && !just_created.insert(planned).second) {
            std::cerr << "checkcp: ERROR: Will not overwrite just-created " << planned
                      << " with " << src << "\n";
            ++errors;
            continue;
        }

        if (fs::is_directory(st)) {
            if (!opts.recursive) {
                std::cerr << "checkcp: " << src << ": Is a directory (use -r to copy recursively)\n";
                ++errors;
                continue;
            }
            // Mirror cp -r behaviour:
            //   dest exists as directory → copy src *into* dest (dest/src_name/)
            //   dest does not exist      → copy src *as* dest
            const fs::path actual_dst = dest_is_dir ? dest / src.filename() : dest;
            // Copying a directory into itself would never end (cp refuses too).
            if (is_within(actual_dst, src)) {
                std::cerr << "checkcp: ERROR: Cannot copy directory " << src
                          << " into itself (" << actual_dst << ")\n";
                ++errors;
                continue;
            }
            finish_loose();
            copy_dir_recursive(src, actual_dst, opts, warnings, errors, copied);
            continue;
        }

        // Devices, FIFOs and sockets: /dev/zero would be read forever.
        if (!fs::is_regular_file(st)) {
            std::cerr << "checkcp: ERROR: " << src << ": not a regular file\n";
            ++errors;
            continue;
        }

        const fs::path actual_dst = dest_is_dir ? dest / src.filename() : dest;

        if (use_shared_sidecar) {
            if (!loose)
                loose = std::make_unique<FileCopier>(opts, warnings, errors, copied);
            loose->add(src, actual_dst, actual_dst.filename(), false, nullptr);
            loose->report();
        } else {
            if (!copy_with_integrity(src, actual_dst, opts, warnings, copied))
                ++errors;
        }
    }

    finish_loose();

    if (!shared_entries.empty()) {
        write_primary_manifest(dest / "checksums.sha256", shared_entries, warnings, errors);
        // A '<file>.sha256' left by an earlier single-file copy is updated too.
        for (const auto& [name, hash] : shared_entries)
            refresh_sidecar_of(dest / name, hash, warnings);
    }

    // Always print a clear integrity status so the outcome is unambiguous
    if (errors == 0 && warnings == 0) {
        std::cerr << "checkcp: VERIFIED — " << copied << " file(s) copied and integrity confirmed.\n";
    } else if (errors == 0) {
        std::cerr << "checkcp: WARNING — " << copied << " file(s) copied but "
                  << warnings << " warning(s). Review warnings above.\n";
    } else {
        std::cerr << "checkcp: FAILED — " << errors << " error(s), "
                  << warnings << " warning(s). " << copied << " file(s) copied before failure.\n";
    }

    // Only 0 and 1, so wrappers can treat 0 as success. Warnings (forced copies,
    // dropped -p bits, replaced destinations) don't change the exit status; every
    // integrity failure that wasn't forced is counted as an error.
    return (errors > 0) ? 1 : 0;
}

int main(int argc, char* argv[]) {
    // Backstop: anything not handled where it happened is reported as an error
    // with a clear message, instead of terminate() aborting mid-copy.
    try {
        return run(argc, argv);
    } catch (const std::exception& e) {
        std::cerr << "checkcp: ERROR: " << e.what() << "\n";
    } catch (...) {
        std::cerr << "checkcp: ERROR: unexpected failure\n";
    }
    return 1;
}
