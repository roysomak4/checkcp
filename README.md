# checkcp

A drop-in replacement for `cp` that maintains SHA-256 integrity sidecars alongside every copied file. It verifies source integrity before copying and warns if a destination file is silently replaced with different content.

```bash
checkcp source/file.txt target/file.txt
# Produces: target/file.txt  +  target/file.txt.sha256
```

## Building from source

### Prerequisites

| Dependency | macOS | Linux |
|---|---|---|
| C++17 compiler | Xcode Command Line Tools (`xcode-select --install`) | `gcc` / `g++` (usually pre-installed) |
| OpenSSL | Homebrew (`brew install openssl`) | `libssl-dev` (Debian/Ubuntu) or `openssl-devel` (Fedora/RHEL) |
| pkg-config | `brew install pkg-config` | `pkg-config` package |

---

### Option A — GNU Make (quickest)

**macOS**

```bash
# 1. Install dependencies
xcode-select --install
brew install openssl pkg-config

# 2. Clone the repository
git clone https://github.com/trisha-neo/checkcp.git
cd checkcp

# 3. Build
make

# 4. (Optional) Install to /usr/local/bin
sudo make install
```

**Linux (Debian / Ubuntu)**

```bash
# 1. Install dependencies
sudo apt update
sudo apt install -y g++ libssl-dev pkg-config

# 2. Clone the repository
git clone https://github.com/trisha-neo/checkcp.git
cd checkcp

# 3. Build
make

# 4. (Optional) Install to /usr/local/bin
sudo make install
```

**Linux (Fedora / RHEL / Rocky)**

```bash
# 1. Install dependencies
sudo dnf install -y gcc-c++ openssl-devel pkg-config

# 2. Clone the repository
git clone https://github.com/trisha-neo/checkcp.git
cd checkcp

# 3. Build
make

# 4. (Optional) Install to /usr/local/bin
sudo make install
```

The compiled binary is placed in the project root as `./checkcp`.

---

### Option B — CMake

**macOS**

```bash
# 1. Install dependencies
xcode-select --install
brew install openssl cmake

# 2. Clone the repository
git clone https://github.com/trisha-neo/checkcp.git
cd checkcp

# 3. Configure
cmake -B build

# 4. Build
cmake --build build

# 5. (Optional) Install to /usr/local/bin
sudo cmake --install build
```

**Linux (Debian / Ubuntu)**

```bash
# 1. Install dependencies
sudo apt update
sudo apt install -y g++ libssl-dev cmake

# 2. Clone the repository
git clone https://github.com/trisha-neo/checkcp.git
cd checkcp

# 3. Configure
cmake -B build

# 4. Build
cmake --build build

# 5. (Optional) Install to /usr/local/bin
sudo cmake --install build
```

**Linux (Fedora / RHEL / Rocky)**

```bash
# 1. Install dependencies
sudo dnf install -y gcc-c++ openssl-devel cmake

# 2. Clone the repository
git clone https://github.com/trisha-neo/checkcp.git
cd checkcp

# 3. Configure
cmake -B build

# 4. Build
cmake --build build

# 5. (Optional) Install to /usr/local/bin
sudo cmake --install build
```

The compiled binary is placed at `build/checkcp`.

---

### Fully static binary (Linux only)

A static build needs no shared libraries at run time, so you can copy one binary to any Linux machine with the same CPU architecture. It is still built as a position-independent executable (`-static-pie`), so ASLR still applies.

```bash
# GNU Make (run `make clean` first if you've already built checkcp)
make STATIC=1

# or CMake
cmake -B build -DCHECKCP_STATIC=ON
cmake --build build
```

To check the result, run `file checkcp`: it should say `static-pie linked`, and `ldd checkcp` should say `statically linked`.

This needs static versions of OpenSSL's `libcrypto`, glibc and libstdc++:

| Distribution | Packages |
|---|---|
| Debian / Ubuntu | `libssl-dev` (includes `libcrypto.a`); glibc and libstdc++ static libraries come with `g++` |
| Fedora / RHEL / Rocky | `openssl-devel openssl-libs-static glibc-static libstdc++-static` (on RHEL/Rocky, `glibc-static` is in the CRB repository) |

While linking you will see warnings that `dlopen`, `getaddrinfo` and `gethostbyname` "require at runtime the shared libraries from the glibc version used for linking". These come from parts of OpenSSL that checkcp never calls (network lookups and loading modules), so you can ignore them. If your system's `openssl.cnf` loads an external provider module, such as a FIPS module, the static binary may not be able to load it. checkcp only needs SHA-256, which is built in.

macOS has no static system libraries, so both options stop with an error there.

---

## Usage

```
Usage: checkcp [OPTIONS] SOURCE DEST
       checkcp [OPTIONS] SOURCE... DIRECTORY

Options:
  -r, -R, --recursive  Copy directories recursively
  -v, --verbose        Report each file copied
  -p, --preserve       Preserve mode, owner and group where permitted; setuid/setgid
                       bits are dropped if the owner/group cannot be kept
  -n, --no-clobber     Do not overwrite existing destination files
  -j, --jobs N         Copy up to N files at once with -r or several sources
                       (default 4; use 1 for spinning disks)
      --force          Copy a source even if it fails its .sha256 check; the
                       destination's sidecar then records the current content
      --verify FILE    Verify FILE against its .sha256 sidecar and exit
  -h, --help           Show this help
```

**Examples**

```bash
# Copy a single file (creates target.txt and target.txt.sha256)
checkcp source.txt target.txt

# Copy multiple files into a directory
checkcp file1.txt file2.txt /dest/dir/

# Copy a directory recursively
checkcp -r source_dir/ /dest/dir/

# Verify an existing file against its sidecar
checkcp --verify target.txt
```

## How it works

For every copy operation `checkcp`:

1. Checks whether the source has an existing `.sha256` sidecar. If the hash does not match (or the sidecar is malformed or the source can't be read), the file is **not copied** and checkcp exits 1. Pass `--force` to copy it anyway; it is then copied with a warning, and the destination's sidecar records the file's current content.
   With `-r`, any `checksums.sha256` in the source tree (such as one written by an earlier `checkcp -r`) is checked the same way, and a file it lists that is missing from the tree is an error. Only devices, FIFOs and sockets are skipped: sources must be regular files, directories or symlinks.
2. Copies the file and computes its SHA-256 hash in a single streaming pass, so the bytes that are checked against the source's sidecar are exactly the bytes that are copied. The copy is written to a hidden temp file next to the destination and only renamed into place once it is complete and its hash checks out, so a refused or failed copy leaves an existing destination untouched. (As with `rsync`, an overwritten destination becomes a new file: hard links to the old one keep the old content. Its mode, and its owner where permitted, are kept.)
3. Warns if the destination previously existed with different content.
4. Records the hashes in sha256sum-compatible format:

   | Command | Checksums written |
   |---|---|
   | `checkcp file dest` | `dest.sha256` next to the copy |
   | `checkcp f1 f2 dir/` | one `dir/checksums.sha256` listing the files by name |
   | `checkcp -r src dir/` | one `dir/src/checksums.sha256` listing every file in the tree by its path relative to that folder (`sub/deep.txt`) |

   An existing `checksums.sha256` is **merged, not overwritten**: lines for the files just copied are updated or added, lines for other files that are still there (for example files skipped by `-n`, or copied by an earlier run) are kept, and lines for files that no longer exist are dropped. Other checksum records an earlier copy left for the same files, such as a `file.sha256` next to a file or a `checksums.sha256` in a subfolder, are updated too, so none of them is left describing old content.

**Exit status:** `0` if every file was copied and its sidecar written, `1` if anything failed (including a source that fails verification without `--force`, or a sidecar that couldn't be written). Warnings, such as a destination replaced with different content, a forced copy, or setuid/setgid bits dropped by `-p`, are printed but don't change the exit status.

Sidecar files follow the standard `sha256sum` format and can be verified independently:

```bash
sha256sum --check target.txt.sha256
```

## Performance

checkcp reads each file once. Large files are hashed on a second thread while they are being written, so hashing and I/O overlap. With `-r`, or when copying several files into a folder, up to 4 files are copied at once (`-j N` to change it). On an Apple M4 with an internal SSD this gives roughly:

| Copy | Before | Now |
|---|---|---|
| One 2 GB file | ~1.0 s | ~0.7 s |
| `-r` of 10,000 small files (180 MB) | ~1.2 s | ~0.6 s |
| `-r` of 200 × 8 MB files | ~1.05 s | ~0.45 s |

On spinning disks, parallel reads cause extra seeking, so use `-j 1` there. The order of `checksums.sha256` and of the copy itself doesn't depend on `-j`.

## What the checksums protect against

The `.sha256` sidecars and `checksums.sha256` files are plain hashes. They are not signed or keyed, so they detect **accidental** changes: bit rot, truncated or interrupted copies, a failing disk, a file edited by mistake. They do **not** protect against someone who deliberately modifies a file: anyone who can change a file can usually also change, or delete, the checksum stored next to it. A `VERIFIED` result means the copy matches the checksums found alongside the source, not that the data is authentic.

To detect deliberate tampering, keep checksums somewhere an attacker can't write, such as a separate read-only location or a signed manifest (for example with `gpg --detach-sign checksums.sha256`), and check them against that copy.
