# FILEID — Magic Number File Identifier

A dual-interface file type identification tool that detects file formats using **magic numbers** (digital signatures) rather than file extensions — the same technique used by forensic tools, antivirus engines, and OS-level file systems.

> **Why this matters in cybersecurity:** Attackers commonly rename malicious files with innocent extensions (e.g. `malware.exe` → `photo.jpg`) to bypass naive extension-based filters. Magic number detection catches this because it reads the actual binary signature baked into the file header — not the name.

---

## Two Interfaces

### 🌐 Browser (No Setup Required)
Open `file_identifier.html` directly in any browser. Drag and drop files for instant identification. **No files leave your device** — everything runs client-side in JavaScript.

### 💻 Command Line (Python)
```bash
python file_identifier.py image.jpg document.pdf archive.zip
```

---

## Demo

Drop any file onto the web UI and instantly see:
- Detected file type
- Full description
- File size
- Raw hex bytes from the file header (with signature bytes highlighted)

---

## How It Works

Every file format has a unique **magic number** — a sequence of bytes at a fixed position in the file header that identifies its true format. For example:

| File Type | Magic Bytes (Hex) | ASCII |
|---|---|---|
| JPEG | `FF D8 FF` | `ÿØÿ` |
| PNG | `89 50 4E 47 0D 0A 1A 0A` | `‰PNG....` |
| PDF | `25 50 44 46` | `%PDF` |
| ZIP | `50 4B 03 04` | `PK..` |
| ELF (Linux binary) | `7F 45 4C 46` | `.ELF` |
| SQLite DB | `53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33` | `SQLite format 3` |

The tool reads the first 512 bytes of a file and matches them against a library of **44 known signatures** — no file extension needed.

For ZIP-based formats (DOCX, XLSX, PPTX), the tool goes one level deeper — it inspects the ZIP's internal directory to distinguish between Office formats and plain archives.

---

## Supported Formats

| Category | Formats |
|---|---|
| **Images** | JPEG, PNG, GIF, BMP, ICO, WebP |
| **Documents** | PDF, DOCX, XLSX, PPTX, DOC/XLS/PPT (legacy), RTF |
| **Archives** | ZIP, RAR, GZIP, BZIP2, 7Z, TAR |
| **Audio** | MP3, WAV, FLAC, OGG, M4A |
| **Video** | MP4, AVI, MKV, FLV |
| **Executables** | EXE (Windows), ELF (Linux), Mach-O (macOS), Shell scripts |
| **Database** | SQLite |
| **Other** | XML, HTML, plain text, compressed files |

---

## CLI Usage

**Identify a single file:**
```bash
python file_identifier.py suspicious_file
```

**Identify multiple files at once:**
```bash
python file_identifier.py file1 file2 file3
```

**Example output:**
```
File Type Identifier - Using Magic Numbers
============================================================

📁 File: photo.jpg
   Type: JPEG
   Description: JPEG image

📁 File: definitely_not_malware.jpg
   Type: EXE
   Description: Windows executable

============================================================
```

---

## Cybersecurity Relevance

- **File type spoofing detection** — identifies files disguised with fake extensions
- **Malware analysis** — first step in triage is confirming what a suspicious file actually is
- **Forensic investigation** — recovered files often have no extension; magic numbers are the only identifier
- **Upload validation** — production web apps should validate file type by magic number, not extension

---

## Project Structure

```
fileid/
├── file_identifier.py      ← Python CLI tool
├── file_identifier.html    ← Standalone browser UI (no server needed)
└── README.md
```

---

## Author

**Sotonwa Jonathan**  
Cybersecurity Analyst (in training) | CS Student @ Ajayi Crowther University  
[LinkedIn](www.linkedin.com/in/sotonwa-jonathan-9aa210412

) · [TryHackMe](https://tryhackme.com/p/sotonwajonathan1)

