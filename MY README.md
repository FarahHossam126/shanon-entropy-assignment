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
