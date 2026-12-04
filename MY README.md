# Entropy-Based Ransomware Detector (OS Security Assignment)

## Overview

In Operating System Security, ransomware and packed or encrypted payloads typically produce byte distributions that appear uniform and pseudo-random. As a result, their **Shannon entropy** approaches the theoretical maximum of **8.0 bits per byte** for 8-bit symbols, whereas structured data or plain text usually exhibits lower entropy (around **3.5 to 5.5 bits per byte** for English text, and **0.0** for empty or single-symbol inputs).

In this assignment, I implemented the core functions in `detector.c` matching the specifications in `detector.h`, verified the test suite on Kali Linux with sanitizers enabled, and implemented a time-windowed directory entropy-jump tracker for the bonus task.

---

## Mathematical & Security Context

For a byte buffer of length $N$ over values $0..255$, let $c_i$ be the count of byte $i$. Its empirical probability is:

$$P(i) = \frac{c_i}{N}$$

Shannon entropy $H$ (measured in bits per byte) is computed over bytes with $c_i > 0$:

$$H = -\sum_{i : c_i > 0} P(i) \log_2 P(i)$$

By convention, $\lim_{p \to 0^+} p \log_2 p = 0$, so zero-frequency byte values contribute nothing to the sum.

From an OS security perspective, high entropy alone does not prove malicious encryption because legitimate compressed or encrypted files can also have high entropy. Combining per-file entropy checks with **safe filesystem operations** (avoiding symlink traversal) and **temporal multi-file jump tracking** provides a stronger signal for rapid mass-encryption activity inside a directory.
---

## Core Implementation in `detector.c`

I implemented the three core functions declared in `detector.h` with defensive input validation and safe POSIX file handling:

### 1. `shannon_entropy(const uint8_t *buf, size_t len)`
* Returns `0.0` immediately when `buf == NULL` or `len == 0`.
* Counts byte frequencies across the 256 possible byte values (`0..255`) using a `size_t counts[256]` array.
* Computes $H = -\sum P(i) \log_2 P(i)$ using `log2()` for bytes with non-zero frequency, normalizing `-0.0` to `0.0`.

### 2. `looks_encrypted(const char *path, double threshold)`
* Checks `path` and inspects file metadata with `lstat()` without following symbolic links.
* Returns `-1` if `path == NULL`, if `lstat()` fails (such as a missing file), if the entry is a symbolic link (`S_ISLNK`), or if it is not a regular file (`!S_ISREG`).
* Opens regular files using `O_RDONLY | O_NOFOLLOW` and reads up to the first **1 MiB** (`1024 * 1024` bytes), handling partial reads and `EINTR` safely.
* Returns `0` for empty files (`0` bytes read), and otherwise returns `1` when the computed entropy is greater than or equal to `threshold` (`entropy >= threshold`) or `0` when it is below `threshold`.

### 3. `scan_dir(const char *dir, double threshold, char **flagged, size_t max)`
* Returns `0` immediately if `dir == NULL`, `flagged == NULL`, `max == 0`, or if the directory cannot be opened with `opendir()`.
* Iterates only over direct entries in `dir` (non-recursive) while skipping `.` and `..`.
* Builds each entry's full path safely, calls `looks_encrypted()`, allocates a copy of the path string on the heap when `looks_encrypted()` returns `1`, stops once `count == max` so `flagged` never exceeds its capacity, and returns the number of flagged files.
---

## Bonus Task: Rapid Low-to-High Entropy Jump Detection

To detect a directory where multiple files jump from low entropy to high entropy within a short time window—a common behavior when ransomware encrypts files in place—I added a stateful tracking mechanism in `detector.c`:

* **`EntropyTracker` state store**
  * Allocates and manages a dynamic list of tracked regular files directly inside a target directory using `lstat()` and `O_NOFOLLOW` (skipping symbolic links and subdirectories).
  * Stores each tracked file's full `path`, previous entropy (`last_entropy`), timestamp of its most recent jump (`jump_time` measured via `CLOCK_MONOTONIC`), and jump flag (`has_jumped`).
* **Time-windowed jump evaluation (`track_dir_entropy_jump`)**
  * Records an initial baseline when a file is observed for the first time without treating new files as jumps.
  * Marks a jump when a previously observed file transitions from `last_entropy < low_threshold` to `curr_entropy >= high_threshold`.
  * Counts how many tracked files in the directory have a recorded jump within `window_sec` seconds of the current scan, returning `1` when the count is at least `min_files` and `0` otherwise.
  ---

## Build, Testing & Verification

The project was built and tested on Kali Linux (`gcc` / `cc` with `-std=c11 -Wall -Wextra -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -lm`):

```bash
make clean && make test
