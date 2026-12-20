# 9. Timeline and hypothesis

## Timeline, UTC

This timeline crosses the Apache log, the USN journal, the MFT, the registry, the Windows logs and memory.

![Timeline overview](diagrams/phases.svg)

| Time UTC | Event | Source |
|----------|-------|--------|
| 2015-08-23 10:32:30 | Automatic copy of the XAMPP dashboard by Wget from 10.20.0.x, until 11:11:14 | access.log |
| 2015-08-23 21:43 | Visual C++ 2008 then XAMPP installed | SOFTWARE, Application.evtx |
| 2015-08-23 21:46 | XAMPP dashboard, then DVWA installed at 21:52 from ::1 | access.log |
| 2015-08-23 22:24:24 | First visit of 192.168.56.147 | access.log |
| 2015-09-02 05:59:46 | The server browser, ::1, connects to DVWA | access.log |
| 2015-09-02 06:04:40 | Cookie stealing XSS opened 6 times until 06:05:05, cookie sent to .147 | access.log, IE history |
| 2015-09-02 08:34:27 | Start of the automated scan | access.log |
| 2015-09-02 08:50:33 | Start of the command injection | access.log, memory |
| 2015-09-02 09:00:57 | Local logon of the administrator | Security.evtx |
| 2015-09-02 09:05:06 | user1 created from a console | SAM, memory |
| 2015-09-02 09:05:22 | Injection POST with net user hacker | access.log, memory |
| 2015-09-02 09:05:25 | hacker created | SAM |
| 2015-09-02 09:19:24 | user1 and hacker added to Remote Desktop Users, POST at 09:19:21 | SAM, access.log |
| 2015-09-02 09:28:30 | A cmd.exe console, PID 1972, opened in the administrator session | pstree |
| 2015-09-02 09:30 | LFI: hosts, data.txt, phpMyAdmin, abc.txt, until 09:42 | access.log |
| 2015-09-02 09:32:42 | data.txt created on the server, read by the LFI at 09:33:23 | MFT, access.log |
| 2015-09-02 10:16:03 | Last command injection POST | access.log |
| 2015-09-02 10:47 | Manual SQL injection, until 11:17 | access.log |
| 2015-09-02 11:25:52 | sqlmap creates tmpukudk.php then tmpbiwuc.php at 11:25:53 | access.log, USN in memory |
| 2015-09-02 11:26:23 | sqlmap deletes its two files | access.log, USN in memory |
| 2015-09-03 06:20 | Reflected XSS, then stored XSS | access.log, memory |
| 2015-09-03 06:52:24 | Second sqlmap os-shell: tmpudvfh.php and tmpbrjvl.php | access.log, USN in memory |
| 2015-09-03 06:59:38 | sqlmap deletes its two files | access.log, USN in memory |
| 2015-09-03 07:01:47 | DVWA database reset by .147, again at 07:04:50 | access.log, USN |
| 2015-09-03 07:03:41 | The administrator browser shows the trapped guestbook and loads a page from 192.168.56.102 | USN, IE cache |
| 2015-09-03 07:10:15 | phpshell.php uploaded | access.log, USN |
| 2015-09-03 07:14:22 | Share `\\Vboxsvr\101` opened in the administrator session | ShellBags |
| 2015-09-03 07:14:48 | webshells.zip created then extracted at 07:14:51 | USN |
| 2015-09-03 07:17:58 | mkdir abc through phpshell.php | access.log, USN |
| 2015-09-03 07:19:32 | First call of c99.php, used until 07:21:37 | access.log |
| 2015-09-03 07:19:49 | Notepad then WordPad started, c99.php fixed at 07:20:45 | UserAssist, USN |
| 2015-09-03 07:20:14 | Copies of c99.php in the administrator Temp folder | USN |
| 2015-09-03 07:31:30 | phpshell2.php uploaded, Meterpreter | access.log, USN |
| 2015-09-03 07:31:54 | phpshell2.php called, Meterpreter session to .147:5656 | access.log, memory |
| 2015-09-03 10:03:01 | Internet Explorer cache and history deleted, 28 files | USN |
| 2015-09-03 10:03:37 | FTK Imager started by the response team | pstree |
| 2015-09-03 10:04:05 | Memory capture | windows.info |
| 2015-09-12 18:10:24 | Administrator logon, again at 18:19:18, after the incident | Security.evtx |
| 2015-09-12 18:18:22 | RDP configuration changed | SYSTEM |
| 2026-11-29 09:58 | Image mounted with ntfs-3g, after acquisition, not part of the incident | MFT |

## Clock reliability

The logs show 9 time changes, event 4616, almost all made by VBoxService.exe, the VirtualBox clock sync. They explain a few gaps around 23 August. During the attack on 2 and 3 September, all sources agree to the second: for example POST at 09:05:22 and account created at 09:05:25.

![The 9 system time changes](captures/01_changements_heure_4616.png)

![Super timeline extract during the webshell phase](captures/02_supertimeline.png)

## Hypothesis

An attacker on the same network, 192.168.56.0/24, with a Kali Linux machine, finds the server on 23 August. On the morning of 2 September, an XSS runs in the administrator browser and sends the DVWA session cookie to the attacker. Then a scanner runs, and the DVWA modules are used one by one: command injection to run code and create the hacker account, LFI to read server files, SQL injection to read the database and get a shell with sqlmap.

On 3 September, the attacker tests XSS, removes the stored XSS by resetting the database, then looks for lasting access: webshells, more and more complete, and finally a PHP Meterpreter that gives a real session on the server. The response team arrives about two and a half hours after the last action.

The web attack was not alone. During these two days, someone was acting directly on the server, in the administrator session: creation of user1, creation of data.txt just before it was read, copy of the webshells from the VirtualBox share, fix of c99.php. These actions follow those of 192.168.56.147 closely. The attacker probably also had direct access to the virtual machine, or an accomplice at the console. The evidence does not settle this.

## Method

For each element, the same path: an observation, a hypothesis, a command to check it, then the result.

![Analysis method](../diagrams/method.svg)
