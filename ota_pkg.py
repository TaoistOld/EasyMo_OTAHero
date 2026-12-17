#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ota_pkg.py — 展锐 Mocor RTOS 智能手表 OTA 包格式处理 (OTA\\0 容器)

已由固件反汇编 + 真实 OTA 包双路验证的结论:
  - 魔数 "OTA\\0" @0x00, 格式版本 @0x04 (1=I23/D1S/Q1C, 3=Z6Pro/ND02)
  - 0x08 源版本时间戳, 0x14 新固件大小, 0x18 目标版本时间戳(与文件名一致)
  - 0x90 tbl_len  表区长度, 也是 body 起点  (校验覆盖的是 [tbl_len:], 不是 data_off!)
  - 0x94 data_off 数据区偏移
  - 0x98 checkXor = body 所有字节异或 (初值0)
  - 0x9C checkSum = body 所有字节累加和 (&0xFFFFFFFF)
  - 0xA0 checkCrc32 = 裸表 CRC32 (poly 0xEDB88320, init=0, 无最终取反)
  - 记录表: ver1 @0xA4 52B/条; ver3 @0x9C 52B/条
  - 补丁段: 标准 BSDIFF40 块

用法:
  python ota_pkg.py info    <ota>
  python ota_pkg.py verify  <ota>
  python ota_pkg.py fix     <ota> [输出]
  python ota_pkg.py patch   <ota> --off 0x100 --hex deadbeef [输出]
  python ota_pkg.py records <ota>
"""
import bz2
import struct
import sys

# ---------------------------------------------------------------- 三重校验
_CRC_TAB = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ 0xEDB88320 if _c & 1 else _c >> 1
    _CRC_TAB.append(_c)


def calc_checks(body: bytes):
    """返回 (checkXor, checkSum, checkCrc32)，与固件 fun_89189AE8 逐位一致。"""
    x = 0
    s = 0
    crc = 0
    tab = _CRC_TAB
    for b in body:
        x ^= b
        s = (s + b) & 0xFFFFFFFF
        crc = tab[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return x, s, crc & 0xFFFFFFFF


def is_ota(data: bytes) -> bool:
    return len(data) >= 0xA4 and data[:4] == b"OTA\x00"


def parse_header(data: bytes):
    if not is_ota(data):
        return None
    h = {
        "ver": struct.unpack_from("<I", data, 0x04)[0],
        "src_ts": struct.unpack_from("<I", data, 0x08)[0],
        "new_size": struct.unpack_from("<I", data, 0x14)[0],
        "dst_ts": struct.unpack_from("<I", data, 0x18)[0],
        "tbl_len": struct.unpack_from("<I", data, 0x90)[0],
        "data_off": struct.unpack_from("<I", data, 0x94)[0],
        "xor": struct.unpack_from("<I", data, 0x98)[0],
        "sum": struct.unpack_from("<I", data, 0x9C)[0],
        "crc": struct.unpack_from("<I", data, 0xA0)[0],
        "size": len(data),
    }
    return h


def verify_bytes(data: bytes):
    """校验并返回报告 dict: {ok, header_ok, checks:[...], header, issues[]}"""
    h = parse_header(data)
    if not h:
        return {"ok": False, "header_ok": False, "header": None,
                "checks": [], "issues": ["缺少 OTA\\0 魔数"]}
    issues = []
    if h["tbl_len"] < 0xA4 or h["tbl_len"] > len(data):
        issues.append(f"tbl_len=0x{h['tbl_len']:x} 越界")
        body = b""
    else:
        body = data[h["tbl_len"]:]
    x, s, c = calc_checks(body)
    out = []
    for name, calc, stored, off in (("checkXor", x, h["xor"], 0x98),
                                    ("checkSum", s, h["sum"], 0x9C),
                                    ("checkCrc32", c, h["crc"], 0xA0)):
        ok = calc == stored
        out.append({"name": name, "calc": calc, "stored": stored, "off": off, "ok": ok})
        if not ok:
            issues.append(f"{name} 不一致: 计算 0x{calc:08x} 头部 0x{stored:08x}")
    return {"ok": all(i["ok"] for i in out) and not issues,
            "header_ok": all(i["ok"] for i in out),
            "header": h, "checks": out, "issues": issues}


def fix_bytes(data: bytes) -> bytes:
    """重算三重校验并写回头部，返回新 bytes（不改变长度）。"""
    h = parse_header(data)
    if not h:
        raise ValueError("不是 OTA 包 (缺 OTA\\0 魔数)")
    if h["tbl_len"] < 0xA4 or h["tbl_len"] > len(data):
        raise ValueError(f"tbl_len=0x{h['tbl_len']:x} 越界")
    body = data[h["tbl_len"]:]
    x, s, c = calc_checks(body)
    d = bytearray(data)
    struct.pack_into("<III", d, 0x98, x, s, c)
    return bytes(d)


# ---------------------------------------------------------------- 记录表
def parse_records(data: bytes):
    """解析记录表。返回 [{idx, addr, size, cs_old, cs_new, patch_off, ...}]"""
    h = parse_header(data)
    if not h:
        return []
    ver = h["ver"]
    recs = []
    if ver == 1:
        base = 0xA4
        end = min(base + h["tbl_len"], len(data))
        o = base
        while o + 52 <= end:
            A = struct.unpack_from("<6I", data, o)
            B = struct.unpack_from("<6I", data, o + 24)
            po = struct.unpack_from("<I", data, o + 48)[0]
            addr, size = A[0], A[2]
            if not (0x1000 <= addr < 0x92000000):
                break
            recs.append({"idx": len(recs), "addr": addr, "rsv": A[1], "size": size,
                         "flag": A[3], "cs_old": A[4], "cs_new": A[5],
                         "patch_off": po, "b_addr": B[0], "b_size": B[2]})
            o += 52
    elif ver == 3:
        o = 0x9C
        for i in range(16):
            if o + 52 > len(data):
                break
            v = struct.unpack_from("<13I", data, o)
            if v[2] == 0:
                break
            recs.append({"idx": i, "addr": v[2], "rsv": v[3], "size": v[4],
                         "flag": v[5], "cs_old": v[0], "cs_new": v[6],
                         "patch_off": v[1], "cs_new2": v[12]})
            o += 52
    return recs


# ---------------------------------------------------------------- BSDIFF 段
def _offtin(buf: bytes) -> int:
    y = buf[7] & 0x7F
    for i in range(6, -1, -1):
        y = y * 256 + buf[i]
    return -y if buf[7] & 0x80 else y


def scan_segs(data: bytes):
    """切出所有 BSDIFF40 段（extra 长度由 bz2 流实测）。"""
    segs = []
    start = 0
    while True:
        i = data.find(b"BSDIFF40", start)
        if i < 0 or i + 32 > len(data):
            break
        cl = _offtin(data[i + 8:i + 16])
        dl = _offtin(data[i + 16:i + 24])
        ns = _offtin(data[i + 24:i + 32])
        if cl < 0 or dl < 0 or ns < 0 or i + 32 + cl + dl > len(data):
            start = i + 8
            continue
        dec = bz2.BZ2Decompressor()
        try:
            dec.decompress(data[i + 32 + cl + dl:])
            if not dec.eof:
                start = i + 8
                continue
        except Exception:
            start = i + 8
            continue
        elen = len(data[i + 32 + cl + dl:]) - len(dec.unused_data)
        total = 32 + cl + dl + elen
        segs.append({"pos": i, "total": total, "newsize": ns})
        start = i + total
    return segs


# ---------------------------------------------------------------- CLI
def cmd_info(path):
    data = open(path, "rb").read()
    h = parse_header(data)
    if not h:
        print(f"[X] 不是 OTA 包: {path}")
        return 2
    print(f"文件: {path}  ({len(data):,} B)")
    print(f"  ver        = {h['ver']}")
    print(f"  源版本ts   = {h['src_ts']} (0x{h['src_ts']:08x})")
    print(f"  目标版本ts = {h['dst_ts']} (0x{h['dst_ts']:08x})")
    print(f"  新固件大小 = {h['new_size']:,} B")
    print(f"  tbl_len    = 0x{h['tbl_len']:x}  (body 起点, 校验覆盖此偏移到文件尾)")
    print(f"  data_off   = 0x{h['data_off']:x}")
    recs = parse_records(data)
    segs = scan_segs(data)
    print(f"  记录表     = {len(recs)} 条")
    for r in recs[:8]:
        print(f"    #{r['idx']} addr=0x{r['addr']:08x} size={r['size']:,} "
              f"cs_old=0x{r['cs_old']:08x} cs_new=0x{r['cs_new']:08x} patch_off=0x{r['patch_off']:x}")
    print(f"  BSDIFF40段 = {len(segs)} 个")
    for s in segs[:8]:
        print(f"    @0x{s['pos']:x} total={s['total']:,} newsize={s['newsize']:,}")
    return 0


def cmd_verify(path):
    data = open(path, "rb").read()
    rep = verify_bytes(data)
    h = rep["header"]
    if not h:
        print(f"[X] 不是 OTA 包: {path}")
        return 2
    print(f"文件: {path}  ({len(data):,} B)  ver={h['ver']}")
    print(f"  body 起点 tbl_len=0x{h['tbl_len']:x}  body={len(data)-h['tbl_len']:,} B")
    ok = True
    for c in rep["checks"]:
        good = c["ok"]
        ok = ok and good
        print(f"  {c['name']:10s} @0x{c['off']:x}  计算=0x{c['calc']:08x}  头部=0x{c['stored']:08x}  {'OK' if good else 'FAIL'}")
    for i in rep["issues"]:
        print(f"  [!] {i}")
    print("  => " + ("全部一致" if ok and not rep["issues"] else "校验不通过 (用 fix 修复)"))
    return 0 if (ok and not rep["issues"]) else 1


def cmd_fix(path, out=None):
    data = open(path, "rb").read()
    try:
        new = fix_bytes(data)
    except ValueError as e:
        print(f"[X] {e}")
        return 2
    out = out or path
    open(out, "wb").write(new)
    rep = verify_bytes(new)
    h = rep["header"]
    print(f"已修复三重校验 -> {out} ({len(new):,} B)")
    print(f"  tbl_len=0x{h['tbl_len']:x}")
    for c in rep["checks"]:
        print(f"  {c['name']:10s} = 0x{c['calc']:08x}")
    # 改动差异：只允许 0x98..0xa0 三处
    diff = [i for i in range(min(len(data), len(new))) if data[i] != new[i]]
    print(f"  改动字节: {len(diff)} 个 -> {[hex(i) for i in diff[:16]]}")
    return 0 if rep["ok"] else 1


def cmd_patch(path, off, hexbytes, out=None):
    data = bytearray(open(path, "rb").read())
    patch = bytes.fromhex(hexbytes)
    if off < 0 or off + len(patch) > len(data):
        print(f"[X] 偏移越界: 0x{off:x}+{len(patch)} > {len(data)}")
        return 2
    data[off:off + len(patch)] = patch
    fixed = fix_bytes(bytes(data))
    out = out or path
    open(out, "wb").write(fixed)
    rep = verify_bytes(fixed)
    print(f"已打补丁 @0x{off:x} ({len(patch)}B) 并重算校验 -> {out}")
    print(f"  verify: {'OK' if rep['ok'] else 'FAIL'}")
    return 0 if rep["ok"] else 1


def main():
    import argparse
    ap = argparse.ArgumentParser(description="展锐 OTA\\0 容器格式处理")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("info"); p.add_argument("path")
    p = sub.add_parser("verify"); p.add_argument("path")
    p = sub.add_parser("fix"); p.add_argument("path"); p.add_argument("-o", "--out", default="")
    p = sub.add_parser("records"); p.add_argument("path")
    p = sub.add_parser("patch")
    p.add_argument("path"); p.add_argument("--off", required=True)
    p.add_argument("--hex", required=True); p.add_argument("-o", "--out", default="")
    a = ap.parse_args()
    if a.cmd == "info":
        return cmd_info(a.path)
    if a.cmd == "verify":
        return cmd_verify(a.path)
    if a.cmd == "fix":
        return cmd_fix(a.path, a.out)
    if a.cmd == "records":
        data = open(a.path, "rb").read()
        if not is_ota(data):
            print("[X] 不是 OTA 包"); return 2
        for r in parse_records(data):
            print(r)
        return 0
    if a.cmd == "patch":
        off = int(a.off, 0)
        return cmd_patch(a.path, off, a.hex, a.out)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
