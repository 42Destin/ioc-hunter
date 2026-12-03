<div align="center">

<img src="assets/demo.svg" width="100%" alt="ioc-hunter demo"/>

<img src="https://img.shields.io/badge/Python-0a0e14?style=for-the-badge&labelColor=0a0e14&logo=python&logoColor=ff9e3d"/>
<img src="https://img.shields.io/badge/analysis-static-ff9e3d?style=for-the-badge&labelColor=0a0e14"/>
<img src="https://img.shields.io/badge/output-JSON-ffd166?style=for-the-badge&labelColor=0a0e14"/>

**Rip IOCs and malicious capabilities out of a malware sample, without ever running it.**

</div>

## ✨ Features

- 🌐 **IOCs**: URLs, IPs, domains, emails, registry keys, Windows paths, BTC wallets
- 🧬 **Capabilities**: APIs grouped by behavior (process injection, anti-analysis, persistence, network, crypto, execution)
- 🔎 **Hidden strings**: ASCII *and* UTF-16LE, plus base64 blobs that decode to readable text
- 📦 **Triage metadata**: MD5, SHA-256, PE / ELF detection, Shannon entropy with a *likely packed* warning
- 🤖 **`--json`** output to pipe into other tools or reports

## 🚀 Quick start

```bash
git clone https://github.com/42Destin/ioc-hunter && cd ioc-hunter
python3 ioc_hunter.py sample.exe
python3 ioc_hunter.py sample.exe --json > report.json
```

## 🧠 How it works

```
bytes ─► ASCII + UTF-16 strings ─► regex IOCs ─► base64 decode ─► API capability map ─► report
  └────► hashes + entropy
```

> 🧪 Static analysis only, nothing is executed. Still, handle real samples inside an isolated VM.
