#!/usr/bin/env python3
# ultra_analyzer.py (Upgraded with ROT1-25 brute force)
import re, sys, base64, binascii, urllib.parse, html, quopri, math, zlib
from collections import Counter
from hashlib import md5, sha1, sha224, sha256, sha384, sha512

# ---------- Utils ----------
def entropy(b):
    if not b: return 0.0
    c = Counter(b)
    n = len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def printable_ratio(b):
    if not b: return 0
    p = sum(1 for x in b if 32 <= x <= 126)
    return p / len(b)

def score(name, val): return {"name":name, "score":val}

# ---------- Encoding ----------
def encodings(s):
    out=[]
    if re.fullmatch(r'[A-Za-z0-9+/=\s]{8,}', s):
        try:
            d=base64.b64decode(s,validate=True)
            out.append(("Base64",95,d))
        except: pass
    if "%" in s or "+" in s:
        d=urllib.parse.unquote_plus(s)
        if d!=s: out.append(("URL Encoding",95,d.encode()))
    if re.fullmatch(r'[0-9a-fA-F]+',s) and len(s)%2==0:
        try: out.append(("Hex Encoding",98,binascii.unhexlify(s)))
        except: pass
    if re.fullmatch(r'[01]{8,}',s) and len(s)%8==0:
        out.append(("Binary Encoding",90,bytes(int(s[i:i+8],2) for i in range(0,len(s),8))))
    if re.fullmatch(r'[0-7]+',s) and len(s)%3==0:
        out.append(("Octal Encoding",85,bytes(int(s[i:i+3],8) for i in range(0,len(s),3))))
    if "&" in s and ";" in s:
        d=html.unescape(s)
        if d!=s: out.append(("HTML Entity Encoding",90,d.encode()))
    if re.search(r'=[0-9A-Fa-f]{2}',s):
        out.append(("Quoted-Printable",90,quopri.decodestring(s)))
    return out

# ---------- ROT ----------
def rot_all(s):
    res=[]
    def rot(n):
        r=""
        for c in s:
            if 'a'<=c<='z': r+=chr((ord(c)-97+n)%26+97)
            elif 'A'<=c<='Z': r+=chr((ord(c)-65+n)%26+65)
            elif c.isdigit() and n<=10: r+=chr((ord(c)-48+n)%10+48)
            else: r+=c
        return r
    res.append(("ROT13",80,rot(13).encode()))
    res.append(("ROT5",70,rot(5).encode()))
    res.append(("ROT47",75,"".join(chr(33+((ord(c)-33+47)%94)) if 33<=ord(c)<=126 else c for c in s).encode()))
    return res

# ---------- ROT Brute Force (1-25) ----------
def rot_decode_all(cipher_text):
    for rot in range(1, 26):
        decoded_text = ""
        for c in cipher_text:
            if c.isalpha():
                ascii_offset = 65 if c.isupper() else 97
                c_code = ord(c)
                new_c_code = (c_code - ascii_offset + rot) % 26 + ascii_offset
                decoded_text += chr(new_c_code)
            else:
                decoded_text += c
        print(f"ROT{rot:02d} : {decoded_text}")

# ---------- Hashing ----------
def hash_detect(s):
    o=[]
    if re.fullmatch(r'[0-9a-fA-F]+',s):
        l=len(s)
        m={32:"MD5",40:"SHA1/RIPEMD160",56:"SHA224",64:"SHA256",96:"SHA384",128:"SHA512/Whirlpool"}
        if l in m: o.append((f"Hash {m[l]}",98,None))
    if s.startswith("$2"): o.append(("bcrypt",99,None))
    if s.startswith("$argon2"): o.append(("Argon2",99,None))
    if "scrypt" in s: o.append(("scrypt",95,None))
    if "pbkdf2" in s.lower(): o.append(("PBKDF2",95,None))
    return o

# ---------- Crypto Heuristics ----------
def crypto_guess(b):
    o=[]
    e=entropy(b)
    pr=printable_ratio(b)
    if e>7.5 and pr<0.2:
        o.append(("High-entropy ciphertext",90,None))
        o.append(("AES/DES/3DES/ChaCha20 (probable)",80,None))
    if b.startswith(b"\x30\x82") or b.startswith(b"-----BEGIN"):
        o.append(("RSA/ECC/TLS Structure",99,None))
    return o

# ---------- XOR ----------
def xor_detect(b):
    for k in range(1,256):
        d=bytes(x^k for x in b)
        if printable_ratio(d)>0.9:
            return [("XOR Encoding/Encryption",92,d)]
    return []

# ---------- Analyze ----------
def analyze(s):
    res=[]
    sb=s.encode(errors="ignore")
    res+=encodings(s)
    res+=rot_all(s)
    res+=hash_detect(s)
    res+=xor_detect(sb)
    res+=crypto_guess(sb)

    for u in ["utf-8","utf-16","utf-32"]:
        try:
            s.encode().decode(u)
            res.append((f"Unicode {u.upper()}",95,None))
        except: pass

    seen=set(); final=[]
    for r in res:
        if r[0] not in seen:
            seen.add(r[0])
            final.append(r)
    return sorted(final,key=lambda x:x[1],reverse=True)

# ---------- Main ----------
if __name__=="__main__":
    if len(sys.argv) > 1:
        data = sys.argv[1]
        if (data.startswith("'''") and data.endswith("'''")) or \
           (data.startswith('"""') and data.endswith('"""')):
            data = data[3:-3]
    else:
        data = sys.stdin.read().strip()

    for n,s,d in analyze(data):
        print(f"[{s}%] {n}")
        if d:
            try:
                print("   preview:", d[:80].decode(errors="ignore"))
            except:
                print("   bytes:", binascii.hexlify(d[:40]).decode())

    # Extra ROT brute force option
    if "--rot-brute" in sys.argv:
        print("\n--- ROT1 to ROT25 brute force ---")
        rot_decode_all(data)
