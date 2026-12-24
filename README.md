# DFIR investigation: WEBSRV-01

![Kali Linux](https://img.shields.io/badge/Kali_Linux-557C94) ![Volatility 3](https://img.shields.io/badge/Volatility-3-1971c2) ![The Sleuth Kit](https://img.shields.io/badge/The_Sleuth_Kit-f08c00) ![plaso](https://img.shields.io/badge/plaso-9c36b5) ![chainsaw](https://img.shields.io/badge/chainsaw-e03131) ![RegRipper](https://img.shields.io/badge/RegRipper-2f9e44) ![YARA](https://img.shields.io/badge/YARA-495057) ![7-Zip](https://img.shields.io/badge/7--Zip-868e96)

Forensic analysis of a compromised Windows web server, from a disk image and a memory dump.
Each section below has its own README with the commands, the screenshots and the result of each step.

The disk image and the memory dump are in the
[evidence release](https://github.com/briw4/dfir-compromised-web-server/releases/tag/evidence).
See [Download](#download) to check and extract them.

## Sections

1. [Evidence and integrity](01-evidence)
2. [Data collection](02-collection)
3. [System context](03-system-context)
4. [Which attacks were carried out](04-attacks)
5. [How many users were added, and how](05-user-accounts)
6. [What traces did the attacker leave](06-attacker-traces)
7. [What software was installed, and by whom](07-software)
8. [What kind of shellcode was used](08-shellcode)
9. [Timeline and hypothesis](09-timeline)
10. [Other observations](10-other-observations)
11. [Bonus: files and folders added](11-added-files)
12. [Indicators, recommendations and conclusion](12-iocs-recommendations)

## Case summary

On 2 and 3 September 2015, the web server WEBSRV-01 was compromised from a machine on the same local network,
192.168.56.147. The attacker used the known vulnerabilities of the DVWA web application one after the other:
command injection, file inclusion, SQL injection, XSS and file upload. They created a Windows account, stole the
administrator web session, dropped webshells and opened a PHP Meterpreter session.

Apache ran in the administrator session, so the attacker got administrator rights. During the attack, someone
was also acting directly on the server console. That person is not identified.

![How the attack unfolded](diagrams/attack-flow.svg)

## Evidence

| File | Size in bytes | MD5 |
|------|---------------|-----|
| incident-disk.raw | 26 843 545 600 | fb4b8c1f9cf5217612b67a0168589448 |
| incident-mem.raw | 1 073 676 288 | d7d9964aa534d4c28286d9785b57db67 |

The hashes were checked at the start and at the end of the analysis. They match the reference values in
[evidence/hashes.txt](evidence/hashes.txt).

### Download

The images are too large for the repository. They are attached to the
[evidence release](https://github.com/briw4/dfir-compromised-web-server/releases/tag/evidence)
as one 7z archive with no password:

| Archive | Size in bytes | SHA-256 |
|---------|---------------|---------|
| websrv01-evidence.7z | 1 489 720 088 | d3b8b914d94cb591deaeb2e99f0261dac933f71d6a01102459ecadd49ef53801 |

The archive holds incident-disk.raw, incident-mem.raw and hashes.txt. Check and extract it:

```
sha256sum -c evidence/archive.sha256
7z x websrv01-evidence.7z
```

After extraction, the images must match [evidence/hashes.txt](evidence/hashes.txt).

## System

| Item | Value |
|------|-------|
| Hostname | WIN-L0ZZQ76PMUF |
| OS | Windows Server 2008 Standard SP1, build 6001, 32-bit |
| Time zone | Pacific Standard Time, UTC-7 |
| IP address | 192.168.56.101 |
| Role | Web server with XAMPP: Apache, MySQL, FileZilla, hosting DVWA |

All times are in UTC.

## Findings

| Question | Answer | Proof |
|----------|--------|-------|
| Which attacks were carried out | Web scan, command injection, LFI, manual SQL injection then sqlmap os-shell, reflected and stored XSS, cookie theft, webshell upload | [section 4](04-attacks) |
| How many users were added, and how | 2 accounts: hacker, RID 1006, through command injection. user1, RID 1005, typed on the console. Both added to Remote Desktop Users, never logged on | [section 5](05-user-accounts) |
| What traces did the attacker leave | phpshell.php, phpshell2.php, c99.php, webshell.php, webshells.zip, sqlmap files `tmp*.php`, folder abc | [section 6](06-attacker-traces) |
| What software was installed, and by whom | None by the attacker. XAMPP 5.6.11 and Visual C++ 2008 installed by the administrator on 2015-08-23 | [section 7](07-software) |
| What kind of shellcode was used | PHP Meterpreter, reverse TCP to 192.168.56.147:5656, run with eval in httpd.exe, PID 2880 | [section 8](08-shellcode) |

The timeline and the hypothesis on how the attack unfolded are in [section 9](09-timeline), the other observations
in [section 10](10-other-observations).

## Indicators of compromise

| Type | Value |
|------|-------|
| IP | 192.168.56.147, attacker and Meterpreter handler on port 5656 |
| User-Agent | sqlmap/1.0-dev-nongit-20150902 |
| URL | /dvwa/hackable/uploads/phpshell.php |
| URL | /dvwa/hackable/uploads/phpshell2.php |
| URL | /dvwa/c99.php |
| MD5 phpshell.php | 3f64cb2915e30a41e8287e978f59dd07 |
| MD5 phpshell2.php | 21044ad5efffff3748b46d597d294978 |
| MD5 c99.php | 86a5679e047b1629832a4cbd89d5ebb7 |
| MD5 webshell.php | 5594112b531660654429f8639322218b |
| Accounts | hacker, RID 1006 / user1, RID 1005 |

The full list is in [section 12](12-iocs-recommendations). The YARA rules are in [iocs/iocs.yar](iocs/iocs.yar).

## Method

![Analysis method](diagrams/method.svg)

## Repository layout

```
01- to 12-         one folder per section: README.md, screenshots in captures/, drawings in diagrams/
diagrams/          overview drawings, Excalidraw sources and SVG
evidence/          reference hashes of the evidence and SHA-256 of the 7z archive
commands/          every command run during the investigation, in order
iocs/              YARA rules
scripts/           usn_ram.sh: finds USN records of given file names in the memory dump
results/           tool outputs: Volatility, YARA scan, web server logs, plaso exports
```
