#!/usr/bin/env python3
import re, sys, base64, binascii, urllib.parse, html, quopri
from math import log2
from collections import Counter

def shannon_entropy(s_bytes):
    if not s_bytes:
        return 0.0
    counts = Counter(s_bytes)
    total = len(s_bytes)
    return -sum((c/total) * log2(c/total) for c in counts.values())

def is_printable_ascii(s_bytes):
    return all(32 <= b <= 126 or b in (9,10,13) for b in s_bytes)

def try_utf_decodes(b):
    outs = []
    for enc in ["utf-8", "utf-16", "utf-32"]:
        try:
            outs.append((enc, b.decode(enc)))
        except:
            pass
    return outs

def detect_base64(s):
    score = 0
    if len(s) >= 8 and re.fullmatch(r'[A-Za-z0-9+/=\s]+', s):
        pad_ok = s.strip().endswith('=') or len(s.strip()) % 4 == 0
        if pad_ok: score += 15
        try:
            dec = base64.b64decode(s, validate=True)
            score += 30
            return ("Base64", score, dec)
        except:
            pass
    return None

def detect_url_encoding(s):
    if "%" in s or "+" in s:
        dec = urllib.parse.unquote_plus(s)
        if dec != s:
            return ("URL Encoding", 25, dec.encode())
    return None

def detect_hex(s):
    if len(s) >= 2 and re.fullmatch(r'[0-9a-fA-F]+', s) and len(s) % 2 == 0:
        try:
            dec = binascii.unhexlify(s)
            return ("Hex Encoding", 35, dec)
        except:
            pass
    return None

def detect_binary_octal(s):
    if re.fullmatch(r'[01]{8,}', s):
        try:
            by = bytes(int(s[i:i+8], 2) for i in range(0, len(s), 8))
            return ("Binary Encoding", 25, by)
        except:
            pass
    if re.fullmatch(r'[0-7]+', s) and len(s) % 3 == 0:
        try:
            by = bytes(int(s[i:i+3], 8) for i in range(0, len(s), 3))
            return ("Octal Encoding", 20, by)
        except:
            pass
    return None

def detect_html_entity(s):
    if "&" in s and ";" in s:
        dec = html.unescape(s)
        if dec != s:
            return ("HTML Entity Encoding", 20, dec.encode())
    return None

def detect_quoted_printable(s):
    if "=" in s and re.search(r'=[0-9A-Fa-f]{2}', s):
        try:
            dec = quopri.decodestring(s)
            return ("Quoted-Printable", 25, dec)
        except:
            pass
    return None

def detect_rot(s):
    def rot13(t):
        return t.translate(str.maketrans(
            'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz',
            'NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm'))
    def rot5(t):
        return ''.join(chr(((ord(c)-48+5)%10)+48) if c.isdigit() else c for c in t)
    def rot47(t):
        return ''.join(chr(33 + ((ord(c)-33+47)%94)) if 33 <= ord(c) <= 126 else c for c in t)

    outs = []
    r13 = rot13(s)
    if r13 != s: outs.append(("ROT13", 15, r13.encode()))
    r5 = rot5(s)
    if r5 != s: outs.append(("ROT5", 10, r5.encode()))
    r47 = rot47(s)
    if r47 != s and r47 != s.strip(): outs.append(("ROT47", 12, r47.encode()))
    return outs

def detect_hash(s):
    outs = []
    if re.fullmatch(r'[0-9a-fA-F]+', s):
        l = len(s)
        mapping = {
            32: "MD5",
            40: "SHA-1",
            56: "SHA-224",
            64: "SHA-256",
            96: "SHA-384",
            128: "SHA-512",
        }
        if l in mapping:
            outs.append((f"Hash ({mapping[l]})", 35, None))
        # RIPEMD-160 overlaps with SHA-1 (40 hex), mark as possible
        if l == 40:
            outs.append(("Hash (RIPEMD-160) [ambiguous]", 25, None))
        # Whirlpool often 128 hex (ambiguous with SHA-512)
        if l == 128:
            outs.append(("Hash (Whirlpool) [ambiguous]", 20, None))
    if s.startswith("$2a$") or s.startswith("$2b$") or s.startswith("$2y$"):
        outs.append(("bcrypt", 40, None))
    if s.startswith("$argon2"):
        outs.append(("Argon2", 40, None))
    if s.startswith("$scrypt$") or "scrypt:" in s:
        outs.append(("scrypt", 35, None))
    if s.startswith("$pbkdf2$") or "PBKDF2" in s:
        outs.append(("PBKDF2", 30, None))
    return outs

def detect_kdf_salt(s):
    outs = []
    if "salt=" in s or "iv=" in s or "nonce=" in s:
        outs.append(("Salt/IV markers", 20, None))
    if "HKDF" in s:
        outs.append(("HKDF", 25, None))
    return outs

def detect_crypto_structures(s):
    outs = []
    pem_headers = [
        ("-----BEGIN RSA PUBLIC KEY-----", "RSA"),
        ("-----BEGIN PUBLIC KEY-----", "RSA/ECC"),
        ("-----BEGIN PRIVATE KEY-----", "PKCS#8 (RSA/ECC)"),
        ("-----BEGIN RSA PRIVATE KEY-----", "RSA"),
        ("-----BEGIN EC PRIVATE KEY-----", "ECC"),
        ("-----BEGIN CERTIFICATE-----", "TLS/SSL cert"),
    ]
    for hdr, name in pem_headers:
        if hdr in s:
            outs.append((name, 45, None))
    return outs

def detect_xor(b):
    best = None
    for key in range(1, 256):
        dec = bytes(x ^ key for x in b)
        if is_printable_ascii(dec):
            score = 25
            txt = dec.decode(errors='ignore')
            if re.search(r'(password|secret|key|http|https|BEGIN)', txt, re.I):
                score += 10
            best = ("XOR Encoding/Encryption", score, dec)
            break
    return best

def analyze(s):
    results = []
    s_str = s.strip()
    s_bytes = s_str.encode()

    for fn in [detect_base64, detect_hex, detect_url_encoding, detect_html_entity, detect_quoted_printable]:
        try:
            res = fn(s_str)
            if res:
                results.append(res)
        except:
            pass

    bo = detect_binary_octal(s_str)
    if bo: results.append(bo)

    results.extend(detect_rot(s_str))
    results.extend(detect_hash(s_str) or [])
    results.extend(detect_kdf_salt(s_str))
    results.extend(detect_crypto_structures(s_str))

    entropy = shannon_entropy(s_bytes)
    if entropy > 4.5 and not is_printable_ascii(s_bytes):
        results.append(("High-entropy blob (likely ciphertext/compressed)", 30, None))

    for enc, dec in try_utf_decodes(s_bytes):
        if enc == "utf-8":
            results.append(("Unicode (UTF-8)", 20, dec.encode()))
        else:
            results.append((f"Unicode ({enc.upper()})", 10, dec.encode()))

    xor_raw = detect_xor(s_bytes)
    if xor_raw: results.append(xor_raw)

    # Variant chains
    chained = []
    for name, score, data in list(results):
        if data:
            # Second-layer Base64
            try:
                dec2 = base64.b64decode(data, validate=True)
                chained.append(("Base64 (second layer)", score + 10, dec2))
            except:
                pass
            # Try hex on decoded text if it looks hex-like
            try:
                s2 = data.decode(errors='ignore').strip()
                if re.fullmatch(r'[0-9a-fA-F]+', s2) and len(s2) % 2 == 0:
                    dec_hex2 = binascii.unhexlify(s2)
                    chained.append(("Hex (second layer)", score + 10, dec_hex2))
            except:
                pass
            # Try URL decoding on decoded layer
            try:
                s2u = urllib.parse.unquote_plus(data.decode(errors='ignore'))
                if s2u != data.decode(errors='ignore'):
                    chained.append(("URL Encoding (second layer)", score + 8, s2u.encode()))
            except:
                pass

    results.extend(chained)

    # Deduplicate by (name, preview) and sort by score
    unique = []
    seen = set()
    for name, score, data in results:
        preview = None
        if data:
            preview = data[:32]
        key = (name, preview)
        if key not in seen:
            seen.add(key)
            unique.append((name, score, data))

    unique.sort(key=lambda x: x[1], reverse=True)
    return unique

def main():
    if len(sys.argv) == 2:
        s = sys.argv[1]
    else:
        s = sys.stdin.read().strip()
        if not s:
            print("Usage: analyzer.py '<string>'  OR  echo '<string>' | analyzer.py")
            sys.exit(1)

    results = analyze(s)
    if not results:
        print("No known pattern detected.")
        return

    for name, score, data in results[:10]:
        print(f"[{score}] Detected: {name}")
        if data:
            # Show safe preview
            try:
                txt = data.decode("utf-8")
                preview = txt[:120].replace("\n", "\\n")
                print(f"    Decoded preview: {preview}")
            except:
                hexprev = binascii.hexlify(data[:64]).decode()
                print(f"    Bytes (hex preview): {hexprev}")

if __name__ == "__main__":
    main()
