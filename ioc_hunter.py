#!/usr/bin/env python3
import argparse
import base64
import binascii
import hashlib
import ipaddress
import json
import math
import re
import sys
from collections import Counter

SUSPICIOUS_APIS = {
    "injection": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx",
                  "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection", "RtlCreateUserThread"],
    "anti-analysis": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                      "OutputDebugString", "GetTickCount", "QueryPerformanceCounter", "ptrace"],
    "persistence": ["RegSetValueEx", "RegCreateKeyEx", "CreateService", "SchTasks", "StartServiceCtrlDispatcher"],
    "network": ["InternetOpen", "InternetConnect", "HttpSendRequest", "URLDownloadToFile", "WSAStartup",
                "socket", "connect", "WinHttpOpen"],
    "crypto": ["CryptEncrypt", "CryptDecrypt", "CryptAcquireContext", "BCryptEncrypt", "CryptGenRandom"],
    "execution": ["ShellExecute", "WinExec", "CreateProcess", "system", "execve", "LoadLibrary", "GetProcAddress"],
}

PATTERNS = {
    "url": re.compile(r"\b(?:https?|ftp)://[\w.-]+(?::\d+)?(?:/[\w./?%&=+#~:-]*)?", re.I),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "domain": re.compile(r"\b(?:[a-z0-9-]{2,63}\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|onion|club|site|online|tk|pw)\b", re.I),
    "email": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    "registry": re.compile(r"\b(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[\w\\ .-]+", re.I),
    "win_path": re.compile(r"[A-Z]:\\(?:[\w .-]+\\)*[\w .-]+\.\w{2,4}\b", re.I),
    "btc_wallet": re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
}
B64 = re.compile(r"\b[A-Za-z0-9+/]{20,}={0,2}")


def strings(data: bytes, min_len: int):
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        yield m.group().decode()
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data):
        yield m.group().decode("utf-16le")


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def valid_ip(s: str) -> bool:
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return not (ip.is_unspecified or ip.is_loopback or str(ip).endswith(".0.0") or s.count(".") != 3)


def hunt(data: bytes, min_len: int):
    found = {k: set() for k in PATTERNS}
    found["base64_decoded"] = set()
    apis = {k: set() for k in SUSPICIOUS_APIS}
    for s in strings(data, min_len):
        for name, rx in PATTERNS.items():
            for hit in rx.findall(s):
                if name == "ipv4" and not valid_ip(hit):
                    continue
                found[name].add(hit)
        for blob in B64.findall(s):
            try:
                dec = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
            except (binascii.Error, ValueError):
                continue
            if len(dec) >= 8 and all(32 <= b < 127 or b in (9, 10, 13) for b in dec):
                found["base64_decoded"].add(f"{blob[:32]}… → {dec.decode()[:80]}")
        for cat, names in SUSPICIOUS_APIS.items():
            for api in names:
                if re.search(rf"\b{re.escape(api)}[AW]?\b", s):
                    apis[cat].add(api)
    return {k: sorted(v) for k, v in found.items() if v}, {k: sorted(v) for k, v in apis.items() if v}


def main():
    p = argparse.ArgumentParser(description="extract IOCs and suspicious capabilities from a sample (static triage)")
    p.add_argument("file")
    p.add_argument("-n", "--min-len", type=int, default=5)
    p.add_argument("--json", action="store_true")
    args = p.parse_args()

    try:
        data = open(args.file, "rb").read()
    except OSError as e:
        sys.exit(f"{args.file}: {e}")

    iocs, apis = hunt(data, args.min_len)
    meta = {
        "file": args.file,
        "size": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy": round(entropy(data), 3),
        "format": "PE" if data[:2] == b"MZ" else "ELF" if data[:4] == b"\x7fELF" else "unknown",
    }

    if args.json:
        print(json.dumps({"meta": meta, "iocs": iocs, "capabilities": apis}, indent=2, ensure_ascii=False))
        return

    c, g, y, r, d, z = "\033[36m", "\033[1;32m", "\033[1;33m", "\033[1;31m", "\033[2m", "\033[0m"
    packed = f" {r}(likely packed / encrypted){z}" if meta["entropy"] > 7.2 else ""
    print(f"{c}[*]{z} {meta['file']} · {meta['format']} · {meta['size']} bytes")
    print(f"{d}    md5    {meta['md5']}\n    sha256 {meta['sha256']}{z}")
    print(f"{d}    entropy{z} {meta['entropy']}{packed}\n")
    if not iocs and not apis:
        print(f"{d}nothing interesting found{z}")
    for name, items in iocs.items():
        print(f"{c}[{name}]{z} {len(items)}")
        for it in items[:25]:
            print(f"    {g}>{z} {it}")
    if apis:
        print(f"\n{c}[capabilities]{z}")
        for cat, items in apis.items():
            print(f"    {y}{cat:<14}{z} {', '.join(items)}")


if __name__ == "__main__":
    main()
