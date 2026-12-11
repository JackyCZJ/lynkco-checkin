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


def extract(apk_path, app_key=None, app_code=None):
    """Return (app_key, app_secret) or None for APKs without KeyVault.

    No recovered secret is printed here. The caller controls output and storage.
    """
    library = read_library(apk_path)
    if library is None:
        return None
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


def main(argv=None):
    import argparse
    import json

    parser = argparse.ArgumentParser(description="从领克 APK 提取 nativeAppKey/Secret")
    parser.add_argument("apk", help="APK 文件路径")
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

    result = extract(args.apk)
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
