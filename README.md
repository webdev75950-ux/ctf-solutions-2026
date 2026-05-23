# 17. CTF Solutions & Creative Techniques

## Classification
- **Category:** Capture The Flag Writeups
- **Source:** Medium, personal blogs, CTFtime
- **Period:** March - May 2026

---

## 17A. No Notes CRLF Challenge -- Timing Oracle Cookie Stealing

**CTF:** Hackena Ramadan CTF
**Author:** db1M (Medium)
**Date:** March 2026
**Category:** Web

### The Challenge
HTTP response splitting (CRLF injection) to steal cookies from an isolated bot, but with **no way to exfiltrate data directly**.

### The Innovation: Timing Oracle
Since data couldn't be sent out, the attacker **encoded information in time**:

1. **Binary search for cookie length** using timing differences
2. **Hybrid character extraction** for speed
3. Each character took ~50 seconds to extract

### Attack Chain
```
CRLF injection -> HTTP response splitting
  -> Control response body with chunked transfer encoding
    -> JavaScript injection (alert/document.write)
      -> Timing oracle encodes cookie data in delay
        -> Binary search extracts cookie length
          -> Hybrid method extracts characters
```

### Solver Design

```python
ORACLE_DELAY  = 6    # seconds JS blocks when condition is TRUE
THRESHOLD     = 4    # distinguish TRUE (>4s) vs FALSE (<4s)
BOT_UP_THRESH = 1.5  # bot is UP when any URL takes longer
```

### Key Insight
> "Removing a feature does not remove all attack surface if response construction still trusts user input. The critical sink here is header generation, not HTML template rendering."

---

## 17B. Ouro no Pescoço Revenge -- Unicode SSRF Bypass

**CTF:** upCTF 2026 (Universidade do Porto)
**Author:** Sérgio Charruadas (thepentesting.ninja)
**Date:** March 2026
**Category:** Web
**Difficulty:** 5-stage chain

### Architecture
- Flask frontend
- Quarkus backend
- Puppeteer bot (visits as admin)

### The 5-Stage Attack Chain

1. **HTML Injection** into comment field -> DOM poisoning by shadowing element IDs
2. **Client-Side Path Traversal (CSPT)** -- `%2F`-encoded slashes survive browser but resolve server-side
3. **Double Parameter Trick** -- Flask sees `file=/tmp/x` (passes path check), Quarkus sees `file=/flag.txt` (reads real flag) via `;` vs `&` parser disagreement
4. **Unicode SSRF** -- fullwidth reverse solidus `＼` (U+FF3C) tricks `furl` host parser into thinking host ends with "localhost" -- but Chromium's NFKC normalization converts it to `/`
5. **Flag exfiltration** via path traversal through `/logout` route

### Key Technique: URL Parser Disagreement
> "Orange Tsai catalogued this in his 2017 Black Hat talk -- two URL parsers rarely agree on how to interpret an ambiguous URL."

The fullwidth backslash (`＼`, U+FF3C):
- `furl` sees: `endsWith("localhost")` -> **PASS**
- Chromium sees: NFKC normalizes to `/` -> **routes to attacker server**

---

## 17C. RITSEC CTF 2026: Zipped Up -- ZipCrypto Plaintext Attack

**CTF:** RITSEC CTF 2026
**Author:** Dargham Ali (Medium)
**Date:** April 2026
**Category:** Digital Forensics

### The Challenge
An encrypted ZIP archive containing a PNG image and a text file with the flag.

### The Technique
**ZipCrypto plaintext attack** using `bkcrack`:
1. Identified the archive uses old weak ZipCrypto encryption
2. PNG files have known headers -- provided reliable known plaintext
3. The PNG was deflated, but using "stored block" mode in DEFLATE created predictable bytes
4. Recovered **internal ZipCrypto keys** (not the password) directly
5. Used keys to decrypt and rewrite the archive without the password

---

## 17D. KalmarCTF 2026: RBG+++ -- Dual_EC_DRBG Crypto

**CTF:** KalmarCTF 2026
**Author:** Sceleri (blog.sceleri.cc)
**Date:** March 2026
**Category:** Cryptography

### The Challenge
Advanced version of "lance-hard?" from the previous year. Involves Dual_EC_DRBG (the NSA-influenced random bit generator).

### The Math
Given modulus N (product of two 137-bit primes), and 136 pairs of (e, r) where:
- r = m^e + m^(e') (mod N)
- e' = 3e + 1337 (mod N)

Factorization of N was feasible due to small size, but e was too large for direct root-finding. Solved by substituting x = m^e.

---

## 17E. ApoorvCTF 2026: Golden Experience Requiem -- Anti-Debug RE

**CTF:** ApoorvCTF 2026
**Author:** Reidho Satria
**Date:** March 2026
**Category:** Reverse Engineering

### The Challenge
A 64-bit PIE Rust ELF binary with **anti-analysis** features. The program generates a flag at runtime but a **tamper byte** can corrupt it if run under a debugger.

### The Solution
1. Identify the tamper byte at global offset `0x54991`
2. Multiple locations write `1` to tamper when debugger detected
3. **Patch all tamper writes to NOP** using r2
4. Set breakpoint when generation loop reaches 0x28 bytes (flag length)
5. Dump the runtime buffer

```bash
# Patch tamper writes to NOPs
r2 -w -q -c "s 0xb6d4; wx 90909090909090; ..." ./challenge

# Dump flag at breakpoint
gdb -q ./challenge_notamper \
  -ex 'break *0x55555555f6af if *(unsigned long*)0x5555555a8988==0x28' \
  -ex 'run' \
  -ex 'x/40cb *(unsigned char**)0x5555555a89a0'
```

**Flag:** `apoorvctf{1_h0pe_5BR_i5_w33kly_rele4as3}`

---

## 17F. KubSTU CTF 2026: RepoForge -- GitLab RCE Chain

**CTF:** KubSTU CTF 2026
**Author:** kore (kore.one)
**Date:** May 2026
**Category:** Web (multi-step)

### The Challenge
A self-hosted GitLab-like platform (RepoForge). Objective: escalate privileges and achieve RCE.

### Attack Chain
1. **SSRF bypass**: `127.0.0.1` -> `127.1` (allowlist bypass)
2. **CRLF injection** via `git://` URL handler -- raw CR/LF bytes to TCP socket
3. **Redis protocol smuggling** -- inject RESP commands to internal Redis
4. **Resque job queue injection** -- `RPUSH` a 110-byte JSON payload
5. **Insecure deserialization** -- worker calls `Klass.new.send(args[0].to_sym, *args[1..])`
6. **RCE as root** -- worker runs with root privileges

### Vulnerabilities Exploited
| # | Vulnerability | CWE |
|---|-------------|-----|
| 1 | SSRF allowlist bypass | CWE-918 |
| 2 | CRLF/protocol smuggling via git:// | CWE-93 / CWE-444 |
| 3 | Unauthenticated Redis | CWE-306 |
| 4 | Insecure deserialization | CWE-502 |
| 5 | Worker runs as root | CWE-250 |

### Total Round-Trips
> "About three HTTP requests to root."

Based on the classic GitLab 11.4.7 RCE chain (CVE-2018-19571 + CVE-2018-19585) by LiveOverflow.

---

## 17G. HTB University CTF 2025: Tinsel Trouble Forensics

**CTF:** HTB University CTF 2025
**Author:** Loay Salah (Medium)
**Date:** April 2026
**Category:** Forensics (all challenges)

### Challenges
1. **Snowy Extension** [very easy]
2. **A Trail of Snow and Deception** [easy] -- PCAP analysis with 7 questions
3. **Santa Giveaway** [medium] -- VMware memory dump with 8 questions:

Required investigation of: malware download URL, process PID, launch location, C2 IP:port, malware family, scheduled task GUID, registry persistence key.

---

## 17H. H@rDl4u6H -- Pragyan CTF 2026 (Multimedia Forensics)

**CTF:** Pragyan CTF 2026
**Author:** wal-z1 (Medium)
**Date:** March 2026
**Category:** Forensics / Steganography

### The Challenge
A single file `smile.bin` containing a Joker-themed puzzle with multiple hidden layers.

### Multi-Layer Solution
1. **File carving**: Separated constituent parts from a concatenated file
2. **LSB audio steganography**: Extracted a passphrase from WAV
3. **7-Zip archive**: Used passphrase to extract more files
4. **Image analysis**: Washed-out PNG revealed patterns in FFT domain
5. **PGP decryption**: Slack data was PGP-encrypted
6. **XOR decryption**: Final stage with derived key

### Key Technique
FFT (Fast Fourier Transform) of the image revealed circular patterns not visible in the spatial domain -- a rare steganography technique.
