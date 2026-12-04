#pragma once
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

// Compute SHA-256 of a file; returns 64-char hex string
std::string sha256_file(const std::filesystem::path& path);

struct CopyOptions {
    bool nofollow_dst = false;   // throw instead of writing through a symlink at dst
    bool preserve     = false;   // -p: keep owner/group where permitted, then the mode
    bool no_clobber   = false;   // never replace an existing dst (atomic, not just checked)
    std::string expected_hash;   // if set, the copy must hash to this before it is committed
    bool allow_mismatch = false; // --force: commit even if expected_hash doesn't match
};

struct CopyResult {
    std::string hash;        // hex SHA-256 of the data read from src
    std::string warning;     // non-empty if -p could not be fully applied
    bool mismatch  = false;  // expected_hash was set and didn't match
    bool committed = false;  // dst now holds the copy
    bool skipped   = false;  // no_clobber: dst appeared, so nothing was replaced
};

// Copy src to dst, reading src once and computing its SHA-256 on the way.
// A regular (or new) dst is written to a temp file in its directory and
// rename()d into place only once the hash is known, so a mismatch or a failure
// leaves the old dst untouched. Non-regular destinations (devices, FIFOs) are
// written in place. A new dst gets src's permission bits (minus umask); a
// replaced one keeps its own mode and, where permitted, owner.
// Throws if src and dst are the same file, or on any I/O error.
CopyResult copy_and_sha256(const std::filesystem::path& src, const std::filesystem::path& dst,
                           const CopyOptions& opts = {});

// -p for a directory: same rules as for files. With nofollow_dst, a symlink at dst
// is not followed. Returns an empty string on success, otherwise a warning.
std::string preserve_dir_attributes(const std::filesystem::path& src,
                                    const std::filesystem::path& dst, bool nofollow_dst);

// Returns the path to the .sha256 sidecar for a given file
std::filesystem::path sidecar_path(const std::filesystem::path& file);

// Read the stored hash (lowercase) from the first line of a sidecar; returns an empty
// string if missing or malformed. Accepts sha256sum's escaped ("\hash  name") lines.
std::string read_sidecar(const std::filesystem::path& sidecar);

// Read every "<hash>  <name>" line of a sha256sum-format file (names unescaped).
// Returns false, with error set, if it can't be read or any line is malformed.
bool read_manifest(const std::filesystem::path& manifest,
                   std::vector<std::pair<std::string, std::string>>& entries,
                   std::string& error);

// Sidecar writers replace the file atomically (temp file + rename) and never
// follow a symlink at the sidecar path.

// Write a sha256sum-compatible sidecar: "<hash>  <filename>\n" (names containing
// \\, \n or \r are escaped as sha256sum does).
void write_sidecar(const std::filesystem::path& sidecar,
                   const std::string& hash,
                   const std::filesystem::path& file);

// Merges this copy's files into a sha256sum-format checksums file. updates maps
// paths relative to the manifest's directory to their new hashes.
// primary (the manifest this copy owns): lines for updated files are replaced
//   and new files added; lines for other files are kept while the file is still
//   a regular file there, and dropped otherwise. Created if missing.
// secondary (one left by an earlier copy): only lines already listing an updated
//   file are changed; nothing is added or dropped, and it is rewritten only if
//   a line changed. Never created.
// Returns a warning (empty if none); throws if the file can't be written.
std::string update_manifest(const std::filesystem::path& manifest,
                            const std::vector<std::pair<std::filesystem::path, std::string>>& updates,
                            bool primary);

// If file has a '<file>.sha256' sidecar recording a different hash, rewrites it
// with hash. Anything that isn't clearly that file's sidecar is left alone.
// Throws if it can't be written.
std::string refresh_sidecar(const std::filesystem::path& file, const std::string& hash);
