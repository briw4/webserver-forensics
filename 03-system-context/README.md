# 3. System context

Before looking for the attack, the first step is to know the machine.

| Item | Value |
|------|-------|
| Hostname | WIN-L0ZZQ76PMUF |
| OS | Windows Server 2008 Standard SP1, build 6001, 32-bit |
| Windows installed | 2015-08-24 06:52:43 UTC |
| Time zone | Pacific Standard Time, ActiveTimeBias 420, so UTC-7 |
| IP address | 192.168.56.101 |
| Disk | One NTFS partition starting at sector 2048 |
| Role | Web server: Apache, MySQL, FileZilla, hosting DVWA |
| Open ports | 80 and 443 Apache, 3306 MySQL, 21 FileZilla, 139 and 445 Windows sharing |
| Remote desktop | No port 3389 open at capture time |
| Memory capture | 2015-09-03 10:04:05 UTC |

All times in this repository are in UTC.

## Disk

![Partitions: NTFS at sector 2048](captures/01_mmls.png)

![NTFS file system](captures/02_fsstat.png)

fsstat shows Windows XP: this is the NTFS format version, 3.1, the same for XP and Server 2008. Memory and registry both show Windows Server 2008.

![Root of C: with the xampp folder](captures/03_fls_racine.png)

## Windows version, name and time zone

![windows.info: version and capture time](captures/04_vol_info.png)

![Windows version and install date](captures/05_reg_winver.png)

![Hostname](captures/06_reg_compname.png)

![Time zone: Pacific, UTC-7 in summer](captures/07_reg_timezone.png)

![Remote desktop configuration](captures/08_reg_termserv.png)

The registry says RDP is denied, but this key was changed on 2015-09-12, after the incident. See [other observations](../10-other-observations).

## Processes and network at capture time

Apache, httpd.exe, was started by xampp-control.exe, itself started by explorer.exe. Apache ran inside the administrator session, with administrator rights. Every command run through the website had these rights.

![Process tree: Apache under xampp-control and explorer](captures/09_pstree.png)

![Open ports and connections](captures/10_netscan.png)

The only connections to another machine go to 192.168.56.1, the VirtualBox host.
