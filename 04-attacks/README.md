# 4. Which attacks were carried out

| Attack | Sources |
|--------|---------|
| Site reconnaissance | access.log |
| Theft of the administrator cookie through XSS | access.log, Internet Explorer history |
| Automated vulnerability scan | access.log |
| Command injection | access.log, memory, error.log |
| File reading through directory traversal | access.log |
| Manual SQL injection, then sqlmap os-shell | access.log, USN journal in memory |
| Reflected and stored XSS | access.log, memory |
| Webshell upload | access.log, USN journal, MFT |
| PHP Meterpreter reverse shell | phpshell2.php, memory |

## Who attacks

access.log keeps one line per request: client IP, date, page, response and browser. The first step is to count requests per IP.

![Requests per IP address](captures/01_ip_requetes.png)

One address stands out: 192.168.56.147, with 4 398 requests, the first one on 2015-08-23 at 22:24:24. Its User-Agents show several tools.

| User-Agent | Requests | Meaning |
|------------|----------|---------|
| sqlmap/1.0-dev | 3 621 | Automatic SQL injection tool |
| MSIE 9.0 | 510 | Scanner posing as Internet Explorer |
| Iceweasel 38.2 | 215 | Kali Linux browser, manual browsing |
| Iceweasel 31.4 | 28 | First visit on 2015-08-23 |
| MSIE 6.0 | 22 | Scanner |
| Python-urllib/2.7 | 2 | Upload of the sqlmap files |

![User-Agents of 192.168.56.147](captures/02_useragents_147.png)

![Last request of 192.168.56.147: the call to phpshell2.php](captures/03_fin_147.png)

### Other addresses

The 10.20.0.x network sent 3 144 Wget requests on 2015-08-23 between 10:32 and 11:11. It is an automatic copy of the XAMPP dashboard, before DVWA was installed. 50 requests of the same network came from browsers. No link with 192.168.56.147 was found. The address ::1 is the server itself.

```
grep ",10\.20\.0\." plaso/apache_utc.csv | head -1 | cut -d, -f1-3
grep ",10\.20\.0\." plaso/apache_utc.csv | tail -1 | cut -d, -f1-3
```

![User-Agents of 10.20.0.x: mostly Wget](captures/04_useragents_10_20.png)

![Requests of 10.20.0.x made with a browser](captures/05_navigateurs_10_20.png)

![Local requests: XAMPP and DVWA installed by the administrator](captures/06_localhost.png)

## Automated scan

On 2 September from 08:34:27, 192.168.56.147 requests pages with random names, asks for folder listings and walks through every DVWA module. This is a vulnerability scanner.

![Start of the scan, fake MSIE User-Agent](captures/07_scanner.png)

## Command injection

Observation: 24 POST requests to the DVWA exec module, between 08:50:33 and 10:16:03. This module pings the address typed by the user. Apache does not log POST content.

Hypothesis: if the attacker added commands after the address, their text may still be in Apache memory.

![The 24 POST requests](captures/08_cmd_injection_post.png)

![Their content found in memory, decoded](captures/09_cmd_injection_decode.png)

![Creation of the hacker account, in memory](captures/10_net_user_ram.png)

![error.log: three weak password rejections](captures/11_error_log_password.png)

Result: memory holds the commands added with `&&`: `dir`, `net user hacker ... /add` and `net localgroup "Remote Desktop Users" hacker /add`. The attacker also hid commands to bypass the DVWA filter, with `&#x26;` and `%64%69%72`, which is `dir` encoded. In error.log, three password policy errors show the first account creation tries with a weak password.

In the line `ip=...102 && net user hacker`, .102 is only the address the page had to ping, not the attacker.

## File reading through directory traversal

Between 09:30 and 09:42, the page parameter of the fi module receives paths with `../../`. The attacker reads files outside the website: the Windows hosts file, Users/Administrator/data.txt, the phpMyAdmin configuration and abc.txt.

![Server files read through directory traversal](captures/12_lfi.png)

![abc.txt is not on the disk, this read failed](captures/13_abc_txt.png)

data.txt was created directly on the server 41 seconds before its first read. See [other observations](../10-other-observations).

## SQL injection

From 10:47 to 11:17, the attacker tests the database by hand: `' or 1=1`, then `union select` to read the version, the user, the database, the table list and the users table. The typing mistakes show a human.

In the commands, the `sed ... | xargs -0 printf '%b'` part only decodes the URLs to make them readable.

![Manual SQL injection, decoded URLs](captures/14_sqli_manuelle.png)

Then sqlmap runs with the os-shell option. sqlmap writes a small PHP file in /xampp/htdocs with INTO OUTFILE, uses it to upload a second file, runs commands, then deletes both. This happens twice: 2 September at 11:25:52 and 3 September at 06:52:24.

![sqlmap writes a PHP file with INTO OUTFILE](captures/15_sqlmap_outfile.png)

![sqlmap runs commands through its files, then deletes them](captures/16_sqlmap_osshell.png)

![error.log: config.inc and access denied](captures/17_error_log_sqlmap.png)

The commands are a test, `echo command execution test`, then `dir`, then `del` to remove the files. The second os-shell stops after the test. error.log keeps two access denied errors, AH01630, at the exact seconds sqlmap writes its file: it is looking for the right path. The two lines `File not found - config.inc` come from a command run by the command injection.

## XSS

On 3 September between 06:20 and 07:03, the attacker tests reflected XSS, `alert('XSS')` then a redirect to the attacker machine with `window.location`, and a stored XSS in the guestbook, xss_s.

![Reflected and stored XSS sent by 192.168.56.147](captures/18_xss_attaquant.png)

## Theft of the administrator cookie

Observation: on 2 September between 05:59 and 06:05, the server browser itself, ::1, opens six times an XSS page that contains `document.cookie` and the address 192.168.56.147.

Hypothesis: if the script ran, the administrator browser visited the attacker machine with the cookie in the URL. This visit must be in the Internet Explorer history.

```
ifind -o 2048 -n "/Users/Administrator/AppData/Local/Microsoft/Windows/History/History.IE5/MSHist012015090120150902/index.dat" $E/incident-disk.raw
```

![The server browser opens the cookie stealing XSS page](captures/19_xss_cookie_localhost.png)

![The IE history holds the visit to 192.168.56.147 with the session cookie](captures/20_index_dat_cookie.png)

Result: the IE history, inode 42722, holds a visit to 192.168.56.147 with `PHPSESSID=gt9jmpq3k9h0hbtrpiqgrj0nc0`. The administrator DVWA session cookie was sent to the attacker.

## Webshell upload

On 3 September the attacker uses the DVWA upload module. The attacker uploads phpshell.php at 07:10:15 and uses it to run `dir` then `mkdir abc`. Then c99.php is used, a full webshell, from 07:19 to 07:21, to run `netstat -an`. Finally phpshell2.php is uploaded at 07:31:30 and called at 07:31:54. This is the last request of the attacker.

![Upload and use of phpshell.php and phpshell2.php](captures/21_upload_webshells.png)

![Use of c99.php](captures/22_c99.png)

![netstat -an sent to c99.php, found in memory](captures/23_c99_netstat.png)

Only phpshell.php and phpshell2.php go through the upload form. c99.php and webshell.php come from webshells.zip, copied directly on the server. See [attacker traces](../06-attacker-traces) and [other observations](../10-other-observations).
