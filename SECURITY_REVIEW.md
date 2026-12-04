# checkcp Security Review (Draft)

- **Date:** 2026-10-11
- **Commit reviewed:** `46194f4` (branch `main`)
- **Files reviewed:** `src/main.cpp`, `src/checksum.cpp`, `src/checksum.h`, `CMakeLists.txt`, `MakeFile`

## Summary

checkcp has several real vulnerabilities. The two most serious can destroy data during normal use: a symlink inside a source tree makes `-r` write (and truncate) files outside the destination, and copying a file onto itself empties it. In both cases the tool still prints `VERIFIED`. Other findings include copies of private files coming out world-readable, `-p` producing root-owned setuid binaries, sidecar writes that follow symlinks, and integrity failures that still exit with code 0.

**Fix first:** findings 1 and 2.

### How the findings were checked

Findings marked **Reproduced** were confirmed by running a test build. OpenSSL wasn't installed on the test machine, so the build used a small shim that maps the `EVP_*` SHA-256 calls to macOS CommonCrypto. The shim only replaces hashing, so it doesn't affect the file-handling behaviour these findings are about. The repository was not modified for testing.

## Findings

| # | Severity | Finding | Location | Status |
|---|----------|---------|----------|--------|
| 1 | High | Symlinks in a source tree make `-r` write outside the destination | `src/main.cpp:189` | Reproduced |
| 2 | High | Copying a file onto itself wipes it and reports success | `src/checksum.cpp:57` | Reproduced |
| 3 | High | Copies of private files become readable by everyone | `src/checksum.cpp:57` | Reproduced |
| 4 | High | `-p` keeps setuid bits but not the owner | `src/main.cpp:137` | Reproduced |
| 5 | Medium | Sidecar files are written through symlinks | `src/checksum.cpp:94`, `:103` | Reproduced |
| 6 | Medium | Tampered sources are re-blessed, and the exit code is still 0 | `src/main.cpp:87`, `:362` | Reproduced |
| 7 | Medium | Race between verifying and copying | `src/main.cpp:86`, `:104`, `:120` | Code review |
| 8 | Low | Hardening and robustness issues (see list) | various | Code review |

---

### 1. Symlinks in a source tree make `-r` write outside the destination (High)

**Location:** `src/main.cpp:189-190`

```cpp
const fs::path rel       = fs::relative(src_entry, src_dir);
const fs::path dst_entry = dst_dir / rel;
```

`fs::relative()` resolves symlinks. For a symlink in the source tree, it returns the path of the link's *target* relative to `src_dir`, such as `../key`. The code then writes to `dst_dir / rel`, which is outside the destination. `entry.is_regular_file()` also follows the link, so the link is treated as a normal file.

The output file is opened with `trunc` before the source is read. When the escaped path lands on the link's own target, that file is emptied. Otherwise the target's contents are written somewhere outside the destination.

**Reproduction:**

```sh
echo secret > key
mkdir src && ln -s "$PWD/key" src/link
checkcp -rv src dst
# checkcp: src/link -> dst/../key
# checkcp: VERIFIED — 1 file(s) copied and integrity confirmed.
wc -c < key                # 0, the file was emptied
cat dst/checksums.sha256   # e3b0c442...  ../key
```

A second test with sibling trees (`w/a/src` copied to `w/b/dst`, with a link to `w/elsewhere/victim.txt`) emptied `victim.txt`.

**Impact:** anyone who controls a source tree you copy can empty or overwrite files you can write to. If root runs the copy, that includes root's files. Nothing in the output warns about it.

**Fix:**

- Build the path with `src_entry.lexically_relative(src_dir)`, which doesn't touch the filesystem, or build it from the iterator's depth.
- Check `entry.is_symlink()` before `is_regular_file()` / `is_directory()`, and either recreate the link or skip it with a warning, as `cp -r` does.
- As a backstop, refuse any `rel` that starts with `..` or is absolute.

### 2. Copying a file onto itself wipes it and reports success (High)

**Location:** `src/checksum.cpp:57` (`copy_and_sha256`)

The destination is opened with `std::ios::trunc` before the source is read. If source and destination are the same file, it is emptied before any data is read.

**Reproduction:**

```sh
echo data > same
checkcp same same
# checkcp: VERIFIED — 1 file(s) copied and integrity confirmed.
wc -c < same      # 0
cat same.sha256   # e3b0c442...  same   (hash of an empty file)
```

The same thing happens through hard links or paths like `dir/../file`. `cp` refuses with "are the same file".

**Fix:** if `fs::exists(dst) && fs::equivalent(src, dst)`, report an error before opening anything.

### 3. Copies of private files become readable by everyone (High)

**Location:** `src/checksum.cpp:57`

New files are created by `std::ofstream`, which uses mode 0666 minus the umask and ignores the source's mode. `cp` keeps the source's mode bits (minus umask) even without `-p`.

**Reproduction:**

```sh
echo secret > key && chmod 600 key
checkcp key copy
ls -l key copy
# -rw-------  key
# -rw-r--r--  copy
```

**Impact:** `checkcp ~/.ssh/id_ed25519 backup/` exposes the private key to every local user.

Even with `-p`, permissions are only applied after the data has been written (`src/main.cpp:135-139`), so the file is briefly readable.

**Fix:** create the destination with `open(dst, O_WRONLY|O_CREAT|O_TRUNC, src_mode & 0777)` so it gets the right mode from the start, then apply the full mode for `-p`.

### 4. `-p` keeps setuid bits but not the owner (High)

**Location:** `src/main.cpp:137`

```cpp
fs::permissions(dst, fs::status(src).permissions());
```

All mode bits are copied, setuid/setgid included, but the owner isn't. The new file belongs to whoever runs checkcp.

**Reproduction:**

```sh
chmod 4755 g
checkcp -p g d/g
ls -l d/g   # -rwsr-xr-x
```

**Impact:** if root runs `checkcp -p` on a user's file, the copy is a root-owned setuid binary whose contents the user chose, which gives that user root. `cp -p` also keeps the owner and drops setuid/setgid if it can't.

**Fix:** mask out `set_uid | set_gid | sticky_bit` unless ownership is also kept (`fchown` succeeds). The same applies to directories at `src/main.cpp:170` and `:196`.

### 5. Sidecar files are written through symlinks (Medium)

**Location:** `src/checksum.cpp:94` (`write_sidecar`), `src/checksum.cpp:103` (`write_dir_sidecar`)

`<dst>.sha256` and `checksums.sha256` are opened with `std::ofstream`, which follows symlinks and truncates the target.

**Reproduction:**

```sh
echo victim > victim
ln -s victim out.sha256
echo hi > in
checkcp in out
cat victim   # 98ea6e4f...  out
```

**Impact:** in a shared writable directory, another user can plant a symlink and overwrite any file the person running checkcp can write. This works even though the user never named the sidecar file. On Linux, `fs.protected_symlinks` only partly helps (it applies to sticky world-writable directories such as `/tmp`).

**Fix:** write the sidecar to a temp file in the same directory, opened with `O_CREAT|O_EXCL|O_NOFOLLOW`, then `rename()` it into place. That also makes sidecar updates atomic.

### 6. Tampered sources are re-blessed, and the exit code is still 0 (Medium)

**Location:** `src/main.cpp:87-92`, `src/main.cpp:362`

When the source fails its hash check, checkcp warns, copies it anyway, and writes a fresh, valid sidecar for the tampered content at the destination. The exit code only reflects errors, not integrity warnings:

```cpp
return (errors > 0) ? 1 : 0;
```

**Reproduction:** change a file that has a sidecar and copy it. A warning is printed, the new sidecar matches the tampered data, and `$?` is `0`.

**Impact:** scripts like `checkcp … && deploy` can't detect a failure, and after one copy the tampering no longer shows up in any later check.

**Fix:**

- Return a distinct non-zero code (for example `2`) when there are warnings.
- Consider refusing to copy on a source mismatch unless `--force` is given.

### 7. Race between verifying and copying (Medium)

**Location:** `src/main.cpp:86`, `:104`, `:120`

- The source is hashed in one read (`:86`) and copied in a second read (`:120`). If it changes in between, the "Source OK" result doesn't describe the bytes that were copied. Fix: compare the hash from the copy pass to the stored hash instead of hashing twice. This also saves a full read of every file.
- The `-n` / `--no-clobber` check (`fs::exists(dst)` at `:104`) has a gap before the file is opened. Fix: open the destination with `O_CREAT|O_EXCL` when `-n` is set.

### 8. Low severity / hardening

- **Unverified directory copies:** `-r` skips every `*.sha256` file (`src/main.cpp:186`), including the source's `checksums.sha256`, so a previously copied tree is never checked on the next copy. Real files that happen to end in `.sha256` are silently dropped.
- **Filename injection into checksum files:** names containing newlines are written raw into `checksums.sha256` (`src/checksum.cpp:107`), so a filename can add fake lines. `sha256sum` escapes such names with a leading `\`.
- **Crashes on uncaught exceptions:** `recursive_directory_iterator` increments, `fs::exists`, `fs::is_directory` and `fs::relative` can throw outside any `try`, which aborts mid-copy. Use the `std::error_code` overloads.
- **Unbounded recursion:** `checkcp -r dir dir/sub` keeps copying into itself.
- **Device files:** top-level sources like `/dev/zero` or FIFOs are read without limit. Consider refusing anything that isn't a regular file.
- **Unchecked OpenSSL calls:** return values of `EVP_DigestInit_ex`, `EVP_DigestUpdate` and `EVP_DigestFinal_ex` aren't checked. A failure produces an empty hash, which is treated as "skipped". In `finalise_hex`, the `hex[65]` buffer is only safe because the digest is SHA-256; if the algorithm ever changes, `len` could reach `EVP_MAX_MD_SIZE` (64) and overflow it.
- **Build hardening:** neither `CMakeLists.txt` nor `MakeFile` sets `-D_FORTIFY_SOURCE=2`, `-fstack-protector-strong` or PIE.
- **Repo hygiene:** `.DS_Store` is committed and should be removed and added to `.gitignore`.

## Scope note

The `.sha256` sidecars aren't signed or keyed, so anyone who can edit a file can edit its sidecar too. They catch accidental corruption, not deliberate tampering. It may be worth saying this in the README so users don't treat `VERIFIED` as a security guarantee.
