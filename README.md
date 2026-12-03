# ioc-hunter

Static triage for malware samples: pulls **IOCs** and **suspicious capabilities** out of a binary without executing it. Pure Python, no dependencies.

```console
$ python3 ioc_hunter.py sample.bin
[*] sample.bin · PE · 367 bytes
    md5    5c4b14a09fd3eff0eb937e399ed5e70d
    sha256 480d4e78d1d801ce826ea3fd89d0e65acf3699da52fab3ce9bf2c9a21c1081a6
    entropy 4.795

[url] 1
    > http://evil-c2.example.com:8443/gate.php
[registry] 1
    > HKCU\Software\Microsoft\Windows\CurrentVersion\Run\updater
[base64_decoded] 1
    > cG93ZXJzaGVsbCAtZW5jIHBheWxvYWQg… → powershell -enc payload from c2

[capabilities]
    injection      CreateRemoteThread, VirtualAllocEx, WriteProcessMemory
    anti-analysis  IsDebuggerPresent
```

## What it finds

- URLs, IPs, domains, emails, registry keys, Windows paths, BTC wallets
- base64 blobs that decode to readable text
- APIs grouped by behavior: injection, anti-analysis, persistence, network, crypto, execution
- hashes, file format and entropy (flags likely packed samples)
- ASCII **and** UTF-16 strings

```bash
python3 ioc_hunter.py <file> [-n min_len] [--json]
```

> Static analysis only, nothing is executed. Handle real samples inside an isolated VM.
