#!/usr/bin/env python3
"""从领克 App 4.3.x 的 libkeyvault.so 固定槽位静态解出 nativeAppKey/Secret。

来源与归属：核心解析逻辑移植自 shovelshit/LynkCoHelper 的
tools/appsecret_keyvault.py（MIT License, Copyright (c) 2026 shovelshit），
仅补充了本仓库用的 CLI 入口。偏移量只对 4.3.x 的 arm64 libkeyvault.so 有效；
App 版本升级后若布局变化需要重新适配（会抛 UnsupportedKeyVault 而不是静默出错）。

用法:
    python3 tools/extract_keyvault.py /tmp/lynkco-4.3.apk
    python3 tools/extract_keyvault.py /tmp/lynkco-4.3.apk --json
"""

import os
import pathlib
import re
import struct
import zipfile


LIBRARY = "lib/arm64-v8a/libkeyvault.so"
TABLE_OFFSET = 0x1130
TABLE_COUNT_OFFSET = 0x1320
ENTRY_SIZE = 0x7C


class UnsupportedKeyVault(ValueError):
    """The APK contains a KeyVault layout not recognized by this extractor."""


def read_library(apk_path):
    """Return the ARM64 library, or None only when the APK has no KeyVault."""
    try:
        with zipfile.ZipFile(apk_path) as archive:
            entries = [name for name in archive.namelist()
                       if name.endswith("/libkeyvault.so")]
            if not entries:
                return None
            if LIBRARY not in entries:
                raise UnsupportedKeyVault("APK 含 KeyVault，但缺少受支持的 ARM64 库")
            return archive.read(LIBRARY)
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        raise UnsupportedKeyVault("APK 无法读取或已损坏") from exc


def extract_from_library(library, app_key=None, app_code=None):
    """Return (app_key, app_secret) from raw libkeyvault.so bytes."""
    count = struct.unpack_from("<I", library, TABLE_COUNT_OFFSET)[0]
    if count != 4 or TABLE_OFFSET + count * ENTRY_SIZE != TABLE_COUNT_OFFSET:
        raise UnsupportedKeyVault("KeyVault 固定槽位数量或位置不符")

    records = []
    for index in range(count):
        entry = TABLE_OFFSET + index * ENTRY_SIZE
        slot = struct.unpack_from("<I", library, entry)[0]
        code_length = struct.unpack_from("<I", library, entry + 0x1C)[0]
        key_length = struct.unpack_from("<I", library, entry + 0x34)[0]
        secret_length = struct.unpack_from("<I", library, entry + 0x78)[0]
        if not (slot == index + 1 and 0 < code_length <= 11
                and 0 < key_length <= 9 and secret_length == 32):
            raise UnsupportedKeyVault("KeyVault 固定槽位元数据不符")
        code = bytes(library[entry + 4 + i] ^ library[entry + 0xF + i]
                     for i in range(code_length))
        key = bytes(library[entry + 0x20 + i] ^ library[entry + 0x29 + i]
                    for i in range(key_length))
        secret = bytes(library[entry + 0x38 + i] ^ library[entry + 0x58 + i]
                       for i in range(secret_length))
        if not re.fullmatch(rb"[0-9A-Za-z]{32}", secret):
            raise UnsupportedKeyVault("KeyVault 命中槽位的密钥格式异常")
        records.append((code.decode("ascii"), key.decode("ascii"), secret.decode("ascii")))

    app_key = app_key or os.environ.get("LYNKCO_APP_KEY")
    app_code = app_code or os.environ.get("LYNKCO_APP_CODE")
    if app_key is None and app_code is None:
        # The first record is the production slot in the verified 4.3.x layout.
        _, app_key, secret = records[0]
        return app_key, secret
    if app_key is not None and not re.fullmatch(r"[0-9]{9}", app_key):
        raise ValueError("appKey 应为 9 位数字")
    if app_code is not None and not app_code.isascii():
        raise ValueError("appCode 应为 ASCII 字符串")
    matches = {(key, secret) for code, key, secret in records
               if (app_key is None or key == app_key)
               and (app_code is None or code == app_code)}
    if len(matches) != 1:
        raise UnsupportedKeyVault("KeyVault 槽位未唯一匹配选择条件")
    return matches.pop()



def extract(apk_path, app_key=None, app_code=None):
    """Return (app_key, app_secret) or None for APKs without KeyVault."""
    library = read_library(apk_path)
    if library is None:
        return None
    return extract_from_library(library, app_key, app_code)


# ---------------------------------------------------------------------------
# 自动获取：官方 CDN 支持 Range，只下载 zip 中央目录 + libkeyvault.so，
# 不需要保存 390MB 的整包，也不需要把解出的密钥写盘。
# ---------------------------------------------------------------------------
VERSION_API = "https://app-api-gw-toc.lynkco.com/app/newest/info"
APK_URL = "https://app-cdn.lynkco.com/android/lynkco-64-v{version}.apk"
LIB_PATH = "lib/arm64-v8a/libkeyvault.so"


def latest_android_version(timeout=15):
    import json as _json
    import urllib.request as _ur

    with _ur.urlopen(VERSION_API, timeout=timeout) as resp:
        data = _json.loads(resp.read().decode("utf-8"))
    version = ((data.get("data") or {}).get("androidNewestVersion") or "").strip()
    if not version:
        raise RuntimeError(f"无法解析最新版本: {data}")
    return version.lstrip("Vv")


def _range(url, start, end=None, timeout=60):
    import urllib.request as _ur

    header = f"bytes={start}-" if end is None else f"bytes={start}-{end}"
    req = _ur.Request(url, headers={"Range": header, "User-Agent": "curl/8.0"})
    with _ur.urlopen(req, timeout=timeout) as resp:
        if resp.status not in (200, 206):
            raise RuntimeError(f"Range 请求失败: HTTP {resp.status}")
        return resp.read()


def fetch_library_bytes(version=None, timeout=60):
    """从官方 CDN 只取 libkeyvault.so（Range + zip 目录解析），返回其字节。"""
    import struct as _struct

    version = version or latest_android_version()
    url = APK_URL.format(version=version)

    tail = _range(url, -65536, timeout=timeout)
    idx = tail.rfind(b"PK\x05\x06")
    if idx < 0:
        raise RuntimeError("APK 尾部未找到 zip EOCD（版本格式可能已变）")
    cd_size, cd_off = _struct.unpack("<II", tail[idx + 12:idx + 20])
    cd = _range(url, cd_off, cd_off + cd_size - 1, timeout=timeout)

    pos = 0
    while pos + 46 <= len(cd):
        if cd[pos:pos + 4] != b"PK\x01\x02":
            raise RuntimeError("zip 中央目录解析失败")
        method = _struct.unpack_from("<H", cd, pos + 10)[0]
        csize = _struct.unpack_from("<I", cd, pos + 20)[0]
        nlen = _struct.unpack_from("<H", cd, pos + 28)[0]
        elen = _struct.unpack_from("<H", cd, pos + 30)[0]
        clen = _struct.unpack_from("<H", cd, pos + 32)[0]
        lho = _struct.unpack_from("<I", cd, pos + 42)[0]
        name = cd[pos + 46:pos + 46 + nlen].decode("utf-8", "replace")
        if name == LIB_PATH:
            head = _range(url, lho, lho + 30 + nlen + elen - 1, timeout=timeout)
            if head[:4] != b"PK\x03\x04":
                raise RuntimeError("zip 本地文件头解析失败")
            nlen2 = _struct.unpack_from("<H", head, 26)[0]
            elen2 = _struct.unpack_from("<H", head, 28)[0]
            data_start = lho + 30 + nlen2 + elen2
            data = _range(url, data_start, data_start + csize - 1, timeout=timeout)
            if method == 8:
                import zlib
                data = zlib.decompress(data, -15)
            elif method != 0:
                raise RuntimeError(f"不支持的 zip 压缩方式: {method}")
            return data
        pos += 46 + nlen + elen + clen
    raise RuntimeError(f"APK({version}) 中未找到 {LIB_PATH}")


def fetch_and_extract(version=None):
    """在线取 libkeyvault.so 并解出 (nativeAppKey, nativeAppSecret)，不落盘。"""
    return extract_from_library(fetch_library_bytes(version))


def main(argv=None):
    import argparse
    import json

    parser = argparse.ArgumentParser(description="从领克 APK 提取 nativeAppKey/Secret")
    parser.add_argument("apk", nargs="?", help="APK 文件路径（配合 --fetch 可省略）")
    parser.add_argument(
        "--fetch",
        action="store_true",
        help="不下载整包：从官方 CDN 按 Range 只取 libkeyvault.so 再解析（不落盘）",
    )
    parser.add_argument("--version", default=None, help="配合 --fetch 指定 APK 版本（默认查最新）")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    parser.add_argument(
        "--save",
        action="store_true",
        help="保存到 ~/.lynkco_secrets.json（0600，脚本自动读取，不写入仓库）",
    )
    parser.add_argument(
        "--mask",
        action="store_true",
        help="输出时打码（默认 --save 时打码，避免贴日志泄露）",
    )
    args = parser.parse_args(argv)

    if args.apk:
        result = extract(args.apk)
    elif args.fetch:
        result = fetch_and_extract(args.version)
    else:
        parser.error("请给出 APK 路径，或用 --fetch 从官方 CDN 在线取")
    if result is None:
        raise SystemExit("该 APK 不含 KeyVault（可能是旧版本），需走模拟器/JDWP 提取")
    key, secret = result

    if args.save:
        out = pathlib.Path.home() / ".lynkco_secrets.json"
        out.write_text(
            json.dumps({"nativeAppKey": key, "nativeAppSecret": secret}, indent=2),
            encoding="utf-8",
        )
        try:
            out.chmod(0o600)
        except OSError:
            pass
        print(f"已保存: {out} (0600)")

    if args.json:
        print(json.dumps({"nativeAppKey": key, "nativeAppSecret": secret}, indent=2))
    else:
        masked = args.mask or args.save
        print(f"nativeAppKey={key}")
        if masked:
            print(f"nativeAppSecret={secret[:4]}...({len(secret)})")
        else:
            print(f"nativeAppSecret={secret}")


if __name__ == "__main__":
    main()
