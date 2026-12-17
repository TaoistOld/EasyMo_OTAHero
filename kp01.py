#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
kp01.py — KP01 资源容器加解密/打包 (逆向复现)

格式:
  "KP01" + <u32 LE ver=3> + 若干 block:
      <4B tag> + <u32 LE len> + <len B 密文>
  密文算法: keystream = SHA256(key + salt + struct.pack('<I', counter))
            salt = tag 本身, 每 32 字节递增 counter, 明文 XOR keystream
  默认主密钥: a35f91c70de248b67719aa3cf0642bd8 (硬编码于原工具)

用途:
  - 解开 res_pack.bin 资源包，取 CERT/KEYD/RPKD
  - 把本工具的自签证书/私钥/OTA 包封成同样格式的容器，便于分发

用法:
  python kp01.py unpack <res_pack.bin> [-o DIR]
  python kp01.py pack   -o <res_pack.bin> CERT=server.crt KEYD=server.key RPKD=app.apk
"""
import hashlib
import struct
import sys
from pathlib import Path

DEFAULT_KEY = bytes.fromhex("a35f91c70de248b67719aa3cf0642bd8")
MAGIC = b"KP01"
VERSION = 3


def keystream(key: bytes, salt: bytes, n: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < n:
        out.extend(hashlib.sha256(key + salt + struct.pack("<I", counter)).digest())
        counter += 1
    return bytes(out[:n])


def decrypt_blob(blob: bytes, tag: bytes, key: bytes = DEFAULT_KEY) -> bytes:
    ks = keystream(key, tag, len(blob))
    return bytes(a ^ b for a, b in zip(blob, ks))


def encrypt_blob(plain: bytes, tag: bytes, key: bytes = DEFAULT_KEY) -> bytes:
    return decrypt_blob(plain, tag, key)  # XOR 自逆


def unpack(data: bytes, key: bytes = DEFAULT_KEY):
    """返回 [(tag_str, plain_bytes)]"""
    if len(data) < 8 or data[:4] != MAGIC:
        raise ValueError("不是 KP01 容器 (缺 KP01 魔数)")
    ver = struct.unpack_from("<I", data, 4)[0]
    pos = 8
    out = []
    while pos + 8 <= len(data):
        tag = data[pos:pos + 4]
        size = struct.unpack_from("<I", data, pos + 4)[0]
        blob = data[pos + 8:pos + 8 + size]
        pos += 8 + size
        out.append((tag.decode("latin-1"), decrypt_blob(blob, tag, key)))
    return ver, out


def pack(entries, key: bytes = DEFAULT_KEY, version: int = VERSION) -> bytes:
    """entries: [(tag_str, plain_bytes)] -> KP01 bytes"""
    buf = bytearray(MAGIC + struct.pack("<I", version))
    for tag_s, plain in entries:
        tag = tag_s.encode("latin-1")
        if len(tag) != 4:
            raise ValueError(f"tag 必须 4 字节: {tag_s!r}")
        blob = encrypt_blob(plain, tag, key)
        buf += tag + struct.pack("<I", len(blob)) + blob
    return bytes(buf)


# 产物命名约定
TAG_FILE = {"CERT": "server.crt", "KEYD": "server.key", "RPKD": "app.apk"}
EXT_TAG = {".crt": "CERT", ".pem": "CERT", ".key": "KEYD", ".apk": "RPKD", ".rpk": "RPKD"}


def main():
    import argparse
    ap = argparse.ArgumentParser(description="KP01 资源容器")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("unpack"); p.add_argument("path"); p.add_argument("-o", "--out", default="kp01_out")
    p = sub.add_parser("pack"); p.add_argument("-o", "--out", required=True)
    p.add_argument("entry", nargs="+", help="TAG=FILE, e.g. CERT=server.crt")
    a = ap.parse_args()
    if a.cmd == "unpack":
        data = Path(a.path).read_bytes()
        ver, items = unpack(data)
        out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
        print(f"KP01 ver={ver}, {len(items)} 个块")
        for tag, plain in items:
            name = TAG_FILE.get(tag, f"{tag}.bin")
            (out / name).write_bytes(plain)
            print(f"  {tag} {len(plain):>7d} B -> {out / name}  sha256={hashlib.sha256(plain).hexdigest()[:16]}...")
        return 0
    if a.cmd == "pack":
        entries = []
        for e in a.entry:
            tag, f = e.split("=", 1)
            entries.append((tag, Path(f).read_bytes()))
        data = pack(entries)
        Path(a.out).write_bytes(data)
        print(f"已打包 -> {a.out} ({len(data):,} B)")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
