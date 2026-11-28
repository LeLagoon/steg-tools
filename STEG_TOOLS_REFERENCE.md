# Steganography Tools — How Each One Actually Works

Source-level reference built from the cloned repos in `sources/` plus the listed web pages.
Tags: **[code]** = verified by reading source here · **[docs]** = from the project's own pages · **[knowledge]** = not reachable/fetchable this session, from general knowledge — verify before relying on it.

---

## 0. Mental model: every technique is one of five things

| Family | Where bits live | Tools here | How you find it |
|---|---|---|---|
| **Append / container tricks** | Bytes after the format's end marker (PNG `IEND`, JPEG `FFD9`), extra chunks, metadata | umahmood/steg, StegX `--polyglot-zip`, metadata/EXIF | `binwalk`, `foremost`, `exiftool`, `pngcheck`, `strings`, zsteg "extradata" |
| **Spatial LSB, sequential** | Low bits of pixel channels / audio samples, in fixed order | stylesuxx, jakekarnes42, hugohrban (lsb), ragibson LSBSteg/WavSteg, wav-steg-py, rafiibrahim8 iSteg, StegOnline, manytools/mobilefish (likely) | zsteg, Stegsolve/StegOnline bit planes + Data Extract, AperiSolve |
| **Spatial LSB, keyed/shuffled** | Low bits at password-derived pseudo-random positions | StegX, OpenStego `randomlsb`, steghide (BMP/WAV/AU) | Bit planes show noise only; you need the password (or crack it) |
| **Transform domain (JPEG DCT)** | LSBs of quantized DCT coefficients | hugohrban (jsteg), steghide (JPEG), OutGuess (hanynet iSteg), jsteg, jphide, F5 | steghide/stegseek, outguess, jsteg, jpseek; zsteg is useless here |
| **Perceptual / signal tricks** | Spectrogram images, autostereograms, invisible Unicode | Coagula, Magic Eye, neatnik Steganographr | Spectrogram viewer, stereogram solver, code-point dump |

**Bit order matters more than anything.** Two tools that both "use LSB of RGB" are often unreadable by each other. The questions to ask every time:
1. Which channels, and in what order (RGB, BGR, RGBA)? Is alpha used?
2. How many bits per channel, and which bit positions?
3. Pixel order: row-major (`xy`), column-major (`yx`), bottom-up (BMP), or shuffled?
4. Payload bit order: MSB-first or LSB-first within each byte?
5. Framing: length header (how many bytes, which endianness, bits or bytes?), magic, terminator, or nothing?

---

## 1. GitHub tools

### 1.1 stylesuxx/steganography (and http://stylesuxx.github.io/steganography) [code]
Browser JS in `script.js`, a canvas plus `getImageData`.
- **Encode:** first it **clears the LSB of every R, G, B value in the whole image** (the "nulled" image). Then each char → `charCodeAt(0).toString(2)` padded to 8 bits, **MSB-first**. The bits go into R,G,B (alpha skipped), pixel by pixel, row-major, by adding 0 or 1.
- **No header, no terminator, no password.** The decoder reads every LSB of the image and prints all of it, so you get the message followed by `\0` bytes (the image was zeroed).
- Characters above U+00FF overflow 8 bits and corrupt the stream (only Latin-1 is safe).
- Capacity check is `len*8 <= w*h*3`.
- **Detection signature:** the LSB plane is all zeros after the message ends. That is a dead giveaway in Stegsolve.
- **Extract with:** `zsteg -E b1,rgb,lsb,xy img.png`.

### 1.2 umahmood/steg (Go) [code]
Not LSB at all. **It appends a ZIP after the cover file.**
- `steg hide -input cover.png -f a.txt -f b.pdf -output out.png` writes `cover bytes ‖ 0C 00 0F 0F 0E 0E (6-byte magic) ‖ ZIP (Deflate) of the files`.
- `steg show -input out.png -outputdir dir/` does `bytes.Index` for the magic and checks that `PK\x03\x04` follows immediately.
- Works with any cover file type, because viewers ignore the trailing bytes.
- **Detection:** `binwalk out.png` (shows a Zip archive), `zsteg` (extradata after IEND), `unzip out.png` (works directly, because ZIP readers locate the central directory from the end of the file), and file size much bigger than the pixels justify.
- Safety note: `os.Create(outputDir + "/" + f.Name)` does not sanitise names, so it is zip-slip prone.

### 1.3 jakekarnes42/steg (Python, image + audio) [code]
`steg conceal MESSAGE CONTAINER OUTPUT` / `steg reveal INPUT OUTPUT` (click CLI). Uses Pillow for images and pydub for audio.
- Payload = **64-bit length header holding the number of *bits*** + message bytes. Built with `bitarray(endian=sys.byteorder)`, which is little on every normal PC. So:
  - the length is a **little-endian uint64 of bit count**;
  - **bits within each byte are LSB-first**.
- **Image:** flattens `getdata()` across **all bands including alpha** (RGBA = 4 bits per pixel), row-major, 1 LSB per band. 1-bit images are rejected. I/F modes use 32-bit samples. BMP/PCX/PPM/PGM/PBM are converted to RGB.
- **Audio:** raw sample bytes, slice-assigning bit 0 of each `sample_width*8`-bit sample. For little-endian PCM this is the true sample LSB. Capacity is 1 bit per sample per channel. It writes any lossless format (wav, flac, aiff, au, …).
- Output must be lossless. A JPEG/MP3 output is refused.
- **Portability bug:** the format depends on host endianness, so files made on a big-endian machine won't decode on little-endian.
- **zsteg view:** because bits are LSB-first, zsteg's *default* packing shows garbage. You need the variant zsteg labels `msb` (in zsteg's code, `:msb` packs the first bit into bit 0). Try `zsteg -E b1,rgba,msb,xy` and skip the first 8 bytes (the length).

### 1.4 hugohrban/steg (C#/.NET) — two methods [code]
`dotnet run hide <lsb|jsteg> <file> <cover> [out] [quality|bitsPerByte]`, `extract <method> <img>`, `capacity`, `compress`.

**Shared container (`HiddenFile.cs`):**
```
[0..12]  magic "steganography" (13 bytes ASCII)
[13]     bitsPerByte (1-8)
[14]     filename length in bytes
[15..x]  filename, UTF-16BE (2 bytes/char)
[+4]     file length, little-endian uint32
[...]    file data
```
**LSB mode (`LSbImage.cs`):**
- Pixels come from `Bitmap.GetPixel`, row-major. Each pixel is treated as a 32-bit **ARGB int**, and bit `8*j + k` is written for j=0..3. That means channel order **B, G, R, A** (alpha used!), and bits k=0..bpb-1 from the bottom of each channel.
- Data bits are **LSB-first** (`bufferMask = 1, <<= 1`).
- **The first 14 bytes (magic + bpb) always use 1 bit per channel**, so the decoder can learn bpb. After that it uses bpb bits per channel.
- Output is always PNG. Capacity = `pixels*4*bpb/8`.

**JSteg mode (`JStegImage.cs`, `JPEGWriter.cs`):**
- A custom **baseline JPEG encoder**: RGB→YCbCr, no chroma subsampling (sampling factors 0x11, i.e. 4:4:4), 8×8 integer DCT (libjpeg `fdct` port), standard quant tables scaled by quality (default Q=50), zig-zag, Huffman.
- **Embedding happens between quantization and Huffman coding.** For each quantized **AC** coefficient (DC skipped) with **|c| > 1**, it sets the LSB of the *magnitude*: `|c| = (|c| & ~1) | bit`, then restores the sign. Coefficients −1, 0, +1 are never touched, and because |c|≥2 stays ≥2, the set of usable coefficients is identical at extraction.
- Bits are LSB-first again, interleaved over Y, Cb, Cr blocks.
- Extractor (`JPEGExtractor.cs`): Huffman-decodes and reads `value & 1` for every AC with |value| > 1.
- Cost: about 14 bytes of JPEG per hidden byte at Q50.
- **Not interchangeable with `jsteg reveal` (lukechampine) or classic JSteg:** the header and coefficient rules differ. Classic JSteg skips only 0 and 1 and uses two's-complement LSB.

### 1.5 Delta-Sec/StegX v2/v3 (Python) — the "modern, hardened" one [code]
`stegx encode -i cover -f file(s) -o out.png [opts]`, `stegx decode -i stego.png -d outdir`, `shamir-split/combine`, `pick-cover`, `benchmark`.

**Pipeline:**
1. **Payload:** multiple files are bundled into a tar. That is compressed with `best` (zlib-9, LZMA, bzip2, zstd-22, zstd+dictionary and brotli-11 all run, the smallest wins and is tagged) or `fast` (zlib).
2. **Key derivation:** Argon2id by default (PBKDF2-SHA256 600k with `--kdf pbkdf2`/`--fips`). Factors are framed with tags `PWD0`/`KFL0`/`YKR0` for password / keyfile / YubiKey. **HKDF-SHA256** then derives separate subkeys, `stegx/v2/aes-256-gcm`, `…/chacha20-poly1305`, `…/pixel-shuffle-seed`, `…/sentinel` and `…/decoy-shuffle-seed`.
3. **Encryption:** AES-256-GCM, optionally wrapped again in ChaCha20-Poly1305 (`--dual-cipher`). The **whole container header is the AEAD associated data**, so tampering breaks the tag.
4. **Container header:**
   - v2, 56 bytes: magic `0x58`, version, kdf_id, flags, kdf params (8), salt (16), AES nonce (12), ChaCha nonce (12), inner_ct_len (4).
   - v3 (90+ bytes): v2 plus header_salt (16), YubiKey challenge nonce (16), kms_wrap length + blob.
   - Flags: compressed, dual, keyfile, adaptive, matrix, yubikey.
5. **Sentinel:** `HMAC-SHA256(sentinel_key, cover_fingerprint)[:16]` replaces the old fixed `STEGX_EOD`. The cover fingerprint is `SHA256("stegx/v2/cover\0" ‖ width ‖ height ‖ mode)`, so it depends only on dimensions and mode and survives embedding.
6. **Positions:** every `(x, y, c)` for c in R,G,B (**alpha never used**; palette images are converted to RGBA; L uses one channel). This list is shuffled by Python's `random.Random(seed).shuffle` (Mersenne Twister). The seed is an Argon2id key over the password with a salt from `SHA256("stegx/v2/position-kdf\0"‖fingerprint)[:16]`, then an HKDF subkey.
   - The **head** (sentinel + header) goes in the first positions.
   - The **body** positions are re-shuffled again with a seed that mixes in the per-embed random `header_salt` (v3). The same password and cover therefore give a different body layout each time.
7. **Embedding:** bits are MSB-first.
   - Default **LSB matching (±1)**: if the LSB is wrong, randomly add or subtract 1 (0→1, 255→254). This avoids the pairs-of-values asymmetry that chi-square and RS tests exploit.
   - `--matrix-embedding` uses **Hamming(7,3)**: 3 message bits per 7 cover LSBs, at most one change per block. syndrome = XOR of the indices (1..7) of the LSBs that are 1; flip position `syndrome ^ msg`.
   - `--adaptive` keeps only pixels with a high cost-map value. The map is computed on the LSB-cleared grayscale image so the decoder can recompute it: a Laplacian edge map, or a HILL-style map (KB high-pass → box blur → inverse → box blur).
8. **Capacity:** `--max-fill` defaults to 25%. Output is always PNG, with Pillow's `Software` chunk stripped and the cover's `compress_level` mirrored.
9. **Extras:**
   - **Decoy / panic regions:** the cover's positions are split 50/50 by a fingerprint-seeded shuffle, and each password unlocks its own half. `--panic-password` wipes the real region's LSBs. `--always-split-cover` fills the unused half with random bits.
   - Shamir k-of-n across several covers.
   - `--polyglot-zip` appends a public ZIP after IEND, which is a normal append trick and is detectable.
10. **Legacy v1 (still readable):** fixed sentinel `b"STEGX_EOD"`, shuffle seed = `PBKDF2-SHA256(pw, "stegx_pixel_shuffle_v1", 390000)` (8 bytes), payload `salt16 ‖ nonce12 ‖ AES-GCM ct` with PBKDF2 at 390k.

**Steganalysis view:** none of the bit-plane tools show anything. There is no fixed magic and the positions are random. Without the password the only signals are statistical (and ±1 at ≤25% fill is designed to beat them), or the `--polyglot-zip` trailer.

### 1.6 Zeecka/AperiSolve — an orchestrator, not a hider [code]
A Flask web app plus Redis workers. It detects the file type and then runs analyzers in parallel. The exact commands it runs (`aperisolve/analyzers/*.py`):

| Analyzer | Command / logic | Runs on |
|---|---|---|
| decomposer (built-in) | Every bit 0–7 of every channel R/G/B/A as a B&W image, plus "superimposed" RGB per bit | images |
| color_remapping | 8 random 0–255 permutation palettes, which expose near-identical colours | images |
| spectrogram | Decodes via `wave`/ffmpeg, then per-channel spectrogram + waveform | audio |
| zsteg | `zsteg <img>` | png |
| steghide | `steghide info img -p PW`, parse `embedded file "X"`, then `steghide extract -sf img -xf X -p PW` (empty password by default) | jpeg, bmp, wav, au |
| outguess | `outguess [-k PW] -r img out` | jpeg (deep) |
| jpseek (JPHS) | via `expect` to feed the password | jpeg |
| jsteg | `jsteg reveal img` | jpeg |
| openstego | `openstego extract -a randomlsb --cryptalgo AES128` (then AES256) `-sf img -xd dir -p PW` | images |
| binwalk | `binwalk --matryoshka --depth=2 --count=100 --size=10485760 -e` | any |
| foremost | `foremost -o dir -i img` | any |
| exiftool, file, strings, identify, pngcheck, pcrt, pdfid, pdfinfo | standard | per type |
| stegoveritas | filters, colour planes, frames (deep) | images / GIF / APNG |

Its wiki (`aperisolve/wiki_content/en/techniques/`) is a solid handbook. Key extra techniques it documents:
- **PNG:** text chunks (`tEXt/zTXt/iTXt`), ICC profile blobs, data after IEND, scanline **filter-type bytes** as a covert channel, **shrunken IHDR height** hiding rows (brute-force w/h until the CRC matches), APNG hidden frames and frame-duration encoding.
- **Text:** zero-width (U+200B/C/D), Unicode tag block U+E0000 ("ASCII smuggling"), variation selectors (one byte per selector after an emoji), invisible math operators U+2062/U+2064, bidi override, homoglyphs, SNOW whitespace.
- **Audio:** spectrogram first, stereo L−R difference, reversing or slowing the track, sample LSB, DTMF/SSTV/Morse/FSK.

---

## 2. Tools from the second list

### 2.1 steghide (JPEG, BMP, WAV, AU) [code — read from `StefanoDeVuono/steghide`]
This is the one to know cold. **It does not overwrite LSBs; it swaps sample values between positions** so the histogram (first-order statistics) is preserved.

**Embedded bitstream (`EmbData::getBitString`):**
```
magic        24 bits  0x73688D
version      unary: CodeVersion(0) × '1' then '0'
enc algo      5 bits  (0 = none, rijndael-128, … see `steghide encinfo`)
enc mode      3 bits  (cbc, ecb, cfb, ofb, nofb, ncfb, stream…)
nplainbits   32 bits
plain (encrypted unless algo = none):
   compressed? 1 bit
   [n_uncompressed_bits 32] if compressed
   zlib-level-9 (default) of:
       checksum? 1 bit, [CRC32 32 bits],
       filename (dir stripped) + 0x00,   (empty if -N)
       file bytes
```
- **Default cipher:** `rijndael-128` in **CBC** when built with libmcrypt (`Arguments.cc`). The Kali page's "Blowfish + MD5" text is the stale Debian description. The key comes from `mcrypt_keygen` with MD5 of the passphrase. The IV is random per embed. Plaintext is padded with random bits to the block size.
- **Position selection (`Selector.cc`):** `seed = XOR of the four 32-bit words of MD5(passphrase)` drives an **LCG** `V = 1367208549·V + 1 (mod 2³²)`, and a lazy Fisher-Yates produces the sample permutation. **Only 2³² possible seeds.** That is the weakness stegseek exploits.
- **Samples, vertices and embedded value:**

| Format | Sample | Samples / vertex | Value per sample | Modulus (bits per vertex) |
|---|---|---|---|---|
| JPEG | each **non-zero** quantized DCT coeff (DC included if ≠0) | 3 | `|c| mod 2` | 2 (1 bit) |
| BMP 24-bit | RGB pixel | 2 | `((R⊕G)&1)<<1 \| ((R⊕B)&1)` | 4 (2 bits) |
| BMP palette | index | 2 small / 3 large | `idx mod m` | 2 / 4 |
| WAV/AU PCM | sample | 2 | `v & 1` | 2 |

  A vertex's value is the sum of its samples' values mod m.
- **Graph-theoretic embedding (`Graph`, `Matching`, heuristics):** each vertex whose value ≠ the needed bit(s) is a node. Edges connect two such vertices when **exchanging one sample value between them** (values within a "radius": JPEG 1, WAV 1 or 20, BMP RGB 100, palette 400) fixes both. A maximum-cardinality matching is approximated with construction heuristics (SMD for JPEG, WKS/DMD) plus augmenting-path searches (BFS/DFS). **Matched pairs swap values**, so the histogram is unchanged. **Unmatched vertices** have one sample adjusted to the nearest value with the right parity.
- **CLI:**
  - `embed -cf cover -ef secret [-sf out] [-p pw] [-e algo [mode] | -e none] [-z 1-9 | -Z] [-K no CRC] [-N no filename] [-f] [-q|-v]`
  - `extract -sf stego [-p pw] [-xf out]`
  - `info file [-p pw]` reports capacity and, with the right password, the embedded name, size and encryption
  - `encinfo` lists the ciphers
  - Install: `sudo apt install steghide`.
- **futureboy.us/stegano** runs steghide server-side, so its output is fully steghide-compatible [docs]. Kali/GeeksforGeeks pages only add install and usage notes [docs].

### 2.2 stegseek (steghide cracker) [docs — README read]
- It is a fork of steghide that **does the slow part once.** In `--crack` mode it computes the seed from each candidate password and checks only whether the first permuted bits decode to magic `0x73688D`. Full decryption happens only on hits. That gives about 14M rockyou passwords in ~2 s. Empty password, filename and so on are added unless `-s`.
- `--seed` (CVE-2021-27211) walks **all 2³² seeds**. Magic, algo, mode and length are **never encrypted**, so this reliably detects steghide content and its size and cipher. **If it was embedded with `-e none`, it extracts the file without any password.**
- `stegseek img wordlist [out]`, `stegseek --seed img`, plus `-t threads`, `-c continue`, `-xf`, and `--embed`/`--extract` (the steghide functionality).

### 2.3 zsteg (Ruby; PNG & BMP) [code]
`gem install zsteg`. Param string format: `<bits>b,<channels>,<lsb|msb>,<order>[,prime]`, e.g. `b2,bgr,msb,xy`.
- **Default checks (`checker.rb`):**
  - **extradata** (zlib stream beyond the scanlines, data after IEND), **metadata** (text chunks), **imagedata** passed to `file`, **chunks**.
  - Unused **scanline padding bits** (BMP row padding, or PNG rows with sub-byte depth).
  - The pedrooaugusto *steganography-png* footer (`0x116b` magic in the last scanline).
  - Then for bits 1–4 × channels (`r g b rgb bgr`, plus `a rgba abgr` if alpha is used) × both bit orders, it extracts with order `xy` (PNG) or `bY, xY` (BMP auto). It only checks the first 256 bytes (`-l`).
  - `-a` uses all orders `xy yx XY YX Xy yX xY Yx`, bits 1–8 and prime-indexed pixels.
- **Orders:** lowercase means ascending, uppercase reversed (`Y` = bottom→top, which is why BMP, stored bottom-up, uses `xY`). `x…` = row-major, `y…` = column-major. `b` = **raw byte stream** of the scanlines, with no channel interpretation.
- **Bit extraction:** for `bN` it takes bits N−1…0 of each channel, highest first. Masks like `-b 0x88` or `00001110` pick arbitrary planes. The `lsb`/`msb` label is the **packing order into output bytes**: `lsb` puts the first extracted bit at the byte's MSB (the "normal" case, e.g. stylesuxx and ragibson); `msb` puts it at bit 0 (LSB-first writers such as jakekarnes42 and hugohrban).
- **Detectors on the extracted stream:** a single repeated char, `OPENSTEGO` header, Camouflage signature (`00 00 ?? ED CD 01` in extradata), **wbStego** 2.x/3.x/4.x headers (Blowfish/Twofish/CAST128/Rijndael), whole-text, `file(1)` magic, zlib streams, printable strings ≥ 8.
- **Extra knobs:** `--shift N` prepends zero bits to fix misalignment, `--step`, `--invert`, `--pixel-align`, `-P` prime only.
- **Tools:** `zsteg-mask` (apply bit masks per channel and write images, i.e. a bit-plane viewer) and `zsteg-reflow` (re-wrap image data to a different width/height, useful for edited IHDR dimensions).
- An analyzer warns when the image is made of NxN blocks (upscaled, so downscale before extracting).
- **Usage:** `zsteg img.png`, `zsteg -a img.png`, `zsteg -E b1,rgb,lsb,xy img.png > out.bin`.
- The bi0s wiki page failed TLS; everything above is from the source.

### 2.4 ragibson/Steganography — LSBSteg, WavSteg, StegDetect [code]
`pip install stego-lsb` gives the `stegolsb` command. The core is `bit_manipulation.lsb_interleave_bytes`: payload bits via `np.unpackbits` (**MSB-first**), written into the low `n` bits of each carrier unit, MSB of the n-bit field first.
- **LSBSteg** (`stegolsb steglsb -h -i in.png -s secret -o out.png -n 2 -c 1`, `-r … -n 2`, `-a` to analyze):
  - Carrier = flattened channels from `getbands()` (RGB or **RGBA incl. alpha**), row-major.
  - Header = **file size** in `sys.byteorder` (little), sized `ceil(bitlen(max_capacity_bits)/8)` bytes (usually 3–4). It is embedded with the same `n`.
  - Default n=2. Saves PNG/BMP, including animated (`save_all`).
  - **zsteg:** `zsteg -E b2,rgb,lsb,xy` (or `b2,rgba`). The first 3–4 bytes are the LE length.
- **WavSteg** (`stegolsb wavsteg -h -i a.wav -s f -o out.wav -n 2`; recover with `-r … -n 2 -b <bytes>`):
  - **No length header**, so you must know `-b`.
  - **Verified quirk:** for multi-byte samples it treats each `sample_width`-byte group big-endian, but WAV PCM is **little-endian**. So with 16-bit audio the "LSBs" written are the low bits of the **high byte**: `-n 2` changes bits 8–9 of each sample, which is audible noise. 8-bit WAV behaves normally. I confirmed this with `np.unpackbits(b"\x34\x12")` → bits of 0x34 then 0x12. The tests only check round-trip, so it isn't caught.
  - Consequence: to extract its output with another tool, read bits `8·(w−1) … 8·(w−1)+n−1` of each sample, not bits 0…n−1.
- **StegDetect** (`stegolsb stegdetect -i img -n 2`): renders `255*(sum of the n LSBs of R,G,B)/(3*mask)` as grayscale. Sequential LSB payloads show up as a noisy band at the top of the image.

### 2.5 pavanchhatpar/wav-steg-py (the original WavSteg algorithm) [code]
`python wav-steg.py -h -s cover.wav -d secret -o out.wav -n 2`; recover with `-r -s out.wav -o secret -n 2 -b <bytes>`.
- Only 8-bit (unsigned) and 16-bit (signed) samples.
- **Sign-magnitude LSB:** it takes `|sample|`, replaces its low n bits, and restores the sign. Samples equal to −32768 are skipped, because they have no positive counterpart.
- Data bits are packed **LSB-first** into n-bit chunks.
- No header; you must know the byte count.
- **Not compatible with ragibson WavSteg** for 16-bit audio, because both bit placement and the sign handling differ.

### 2.6 rafiibrahim8/iSteg (Java, GUI + CLI) [code]
`java -jar iSteg-v2.01_CLI.jar`. Hides a file or text in PNG output with 1 or 2 bits per channel.
- **Pixel (0,0)** is a flag pixel: R LSB = bitCount−1, G LSB = type (0 file, 1 text), B LSB = encrypted. **Pixel 1 is unused.** Data starts at **pixel 2**, row-major, R,G,B only (alpha preserved).
- Each pixel carries a 3·bitCount-bit chunk, **MSB-first**: R gets the top bits, then G, then B.
- **Layout:**
  - file mode: `"iSteg0"` magic, then 30-bit size (in chunks), 12-bit name size, file data, then filename;
  - text mode: magic, 18-bit size, text.
- **Crypto:** AES-256-CBC/PKCS5. The key is **PBKDF2-HMAC-SHA256, 4096 iterations**, with a random 16-byte salt. The blob is `IV16 ‖ salt16 ‖ ciphertext`. Filename and data are encrypted separately.
- **zsteg:** with bitCount=1 the magic starts 6 bits in (after 2 pixels × 3 channels), so `zsteg -E b1,rgb,lsb,xy --shift 2` aligns it to show `iSteg0`. With bitCount=2 the data starts 12 bits in, so `b2,rgb,lsb,xy --shift 4`.

### 2.7 hanynet iSteg (macOS) — *different tool, same name* [docs + knowledge]
- [docs] It is a GUI front-end for **OutGuess 2.0** and hides a file in a **JPEG**.
- [knowledge] OutGuess embeds in DCT coefficient LSBs (skipping 0/1). A key-seeded RC4 PRNG picks which coefficients to use, and unused coefficients are then adjusted to **restore the DCT histogram** (statistical correction).
- Extract with `outguess -k "key" -r in.jpg out`. AperiSolve runs it with or without `-k`.

### 2.8 StegOnline (Ge0rg3) — web port of Stegsolve [code + docs]
- Angular, entirely client-side.
- **Features:** browse 32 bit planes (8 per R/G/B/A), full alpha, inverse, PNG chunk view, palette browser, RGBA dump, Embed/Extract data, hide an image in bit planes, and a CTF checklist page.
- **Extract** (`extract-data.service.ts`):
  - options: chosen bit positions per channel, **channel order** (e.g. `b,r,g,a`), Row or Column pixel order, MSB or LSB order within the selected bits;
  - output is a **hex string with trailing `00` bytes trimmed**;
  - no header or password handling, it is a raw bit dump.
- **Embed** mirrors Extract, but **drops alpha from the channel order** and can pad the remaining planes with zeros.

### 2.9 Stegsolve (caesum.com `Stegsolve.jar`) [knowledge — ctf-tools clone held no installer; jar not downloaded]
- Install via `ctf-tools/stegsolve/install`: it downloads the jar and creates a `java -jar Stegsolve.jar` wrapper. Or download it manually and run `java -jar Stegsolve.jar`.
- **Viewer arrows** cycle through: Normal, Colour Inversion (XOR), Alpha/Red/Green/Blue planes 7→0, Full alpha/red/green/blue, Random colour map 1–3, Gray bits.
- **Analyse menu:**
  - **File Format:** header fields, chunks, trailing data.
  - **Data Extract:** tick bits per channel, choose Row/Column order, LSB/MSB first, and RGB order permutation, then preview hex/ASCII and save. This is the same model as zsteg/StegOnline.
  - **Stereogram Solver:** shifts the image against itself and differences it; drag the offset until the hidden shape appears.
  - **Frame Browser:** GIF frames.
  - **Image Combiner:** XOR / OR / AND / ADD / SUB / MUL / lightest / darkest / interlace of two images. This is the classic "two near-identical images" trick: XOR reveals the difference.

### 2.10 Coagula (image → sound) [docs]
- Each **image row is a sine oscillator**: higher rows are higher frequencies.
- Each **column is a time slice**, and **brightness is amplitude**.
- **Red goes to the left channel, green to the right, yellow (R+G) to the centre. Blue turns the sine into narrowband noise.**
- Draw on black → F5 / "Render image without blue/noise" → save WAV.
- Loads BMP, GIF, JPG, EMF and WMF; saves BMP.
- Coagula itself is a synth. The steg use is user-side: render text/an image, ship the WAV. The stenge.info recipe is a 500×300 black BMP with white text → Coagula → WAV.
- **Reveal:** spectrogram in Sonic Visualiser (Layer → Add Spectrogram, log frequency scale), Audacity (track menu → Spectrogram), Spek, `sox in.wav -n spectrogram -o s.png`, or AperiSolve. Check L and R separately, since colour → stereo means different images can sit in each channel.

### 2.11 Other web tools
| Site | What it is | Algorithm known? |
|---|---|---|
| magiceye.ecksdee.co.uk | **Autostereogram solver**, not a data hider: shift-and-compare to reveal the depth image | [docs] |
| manytools.org image encoder | Text or a small image into a PNG host (≤256 KB host, ~250k chars) | Not disclosed; try zsteg/StegOnline [docs] |
| mobilefish.com | Message (≤5000 chars) or file (≤100 KB) into a cover, output **always PNG**, optional password, server-side | Not disclosed [docs] |
| futureboy.us/stegano | **steghide** backend, output compatible with steghide/stegseek | [docs] |
| neatnik.net/steganographr | Hides text in **zero-width Unicode characters** inside cover text | Site unreachable (ECONNREFUSED) and no public repo; [knowledge] binary → U+200C/U+200D-style mapping. Decode with a code-point dump |

---

## 3. Who can read whose output

| Hidden with | Extract / detect with |
|---|---|
| stylesuxx | `zsteg -E b1,rgb,lsb,xy`, Stegsolve Data Extract (RGB bit 0, row, MSB first) |
| ragibson LSBSteg n | `zsteg -E b{n},rgb[a],lsb,xy` (skip the 3–4-byte LE length) or `stegolsb steglsb -r -n n` |
| jakekarnes42 | `zsteg -E b1,rgba,msb,xy` (skip 8 bytes) or `steg reveal` |
| hugohrban lsb | channel order B,G,R,A, LSB-first: `zsteg -E b1,bgra,msb,xy` shows `steganography` (bpb=1); for bpb>1 bytes 0–13 are 1-bit and the rest are bpb-bit, so you need the tool or a script |
| hugohrban jsteg | only its own extractor |
| rafiibrahim8 iSteg | `zsteg … --shift 2` to confirm the magic; content needs the tool (and the password if encrypted) |
| umahmood | `binwalk -e`, `unzip`, `foremost` |
| steghide / futureboy | `steghide extract -sf f -p ''`, `stegseek f rockyou.txt`, `stegseek --seed f` |
| OutGuess / hanynet iSteg | `outguess [-k key] -r f out` |
| StegX | needs the password and keyfile; essentially undetectable by LSB tools |
| WavSteg variants | the same tool with the correct `-n` and `-b`; check the carrier layout (§2.4 vs §2.5) |
| Coagula | spectrogram |

---

## 4. Triage workflow (merged from 0xRick, fareedfauzi (page 404'd), AperiSolve methodology)
1. `file`, `exiftool`, `strings -n 6`, `xxd | head`/`tail`. Check the magic bytes match the extension and look for trailers.
2. `binwalk file` / `binwalk -e`, `foremost -i file`. Embedded archives can be cracked with `fcrackzip -u -D -p wordlist z.zip` or `john`.
3. **PNG:** `pngcheck -vtp7`. If IHDR has a CRC error, brute-force width/height (PCRT). Then `zsteg -a`, plus bit planes in Stegsolve/StegOnline/AperiSolve.
4. **BMP:** `zsteg` (uses `bY`/`xY`), steghide.
5. **JPEG:** `steghide info`, `steghide extract -p ''`, `stegseek --seed`, `stegseek f rockyou.txt`, then `outguess -r`, `jsteg reveal`, `jpseek`. Don't bother with zsteg.
6. **Visual:** Stegsolve planes, random colour maps (near-identical colours), an XOR combiner if you have two images, the stereogram solver.
7. **Audio:** spectrogram (both channels), L−R difference, reversed/slowed playback, `steghide` (WAV/AU), WavSteg with n=1..4, DTMF/SSTV/Morse.
8. **Text:** dump non-ASCII code points (zero-width, tag block, variation selectors, homoglyphs, whitespace/SNOW).
9. Or upload to AperiSolve, which runs most of the above in one pass.
