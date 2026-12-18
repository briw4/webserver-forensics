# 6. What traces did the attacker leave

The attacker cleaned up very little: only the sqlmap files and the stored XSS were removed.

| Trace | Detail |
|-------|--------|
| Webshells | phpshell.php, c99.php, webshell.php, phpshell2.php which is Meterpreter |
| Archive and folders | webshells.zip, folder webshells/, folder uploads/abc/ |
| Temporary copies | c99.php and `c99 (2).php` in the administrator Temp folder |
| Accounts | hacker and user1 |
| Log traces | access.log, error.log, php_error_log |
| Memory traces | Injected commands, XSS payloads, Meterpreter stage in httpd.exe |
| Deleted files | The 4 sqlmap PHP files, found in memory |

## The USN journal

The USN journal records every file creation, rename and deletion. It was exported with plaso, then searched for the webshell names.

![USN journal: webshells, archive and abc folder](captures/01_usn.png)

![Files dropped on 3 September](diagrams/usn-sequence.svg)

No web request arrives at 07:14:48. At 07:14:22 the administrator Explorer opens the VirtualBox share `\\Vboxsvr\101`. So webshells.zip was copied from this share, directly on the server.

## MACB dates and the c99.php inode

![MACB dates of the dropped files](captures/02_macb.png)

![Inode 62333, c99.php](captures/03_istat_c99.png)

The `$STANDARD_INFORMATION` dates of c99.php are from 2012 and 2014: they come from the ZIP archive. The real arrival date is the one of `$FILE_NAME` and of the USN journal: 2015-09-03 at 07:14:51. The access dates of 2026 are not usable, see [other observations](../10-other-observations).

## Extraction and content of the files

![Webshells extracted by inode](captures/04_icat_webshells.png)

![Parent folders: DVWA uploads, DVWA root, administrator Temp](captures/05_ffind_parents.png)

![Content of phpshell.php and phpshell2.php](captures/06_contenu_webshells.png)

![Content of webshells.zip and MD5 of the files](captures/07_zip_md5.png)

phpshell.php is one line: `system($_GET["cmd"])`. It runs any command passed in the URL. phpshell2.php is the Meterpreter, see [shellcode](../08-shellcode).

## Exposed data

What the attacker could read with the SQL injections:

![DVWA config: root with no password, users table with MD5 hashes](captures/08_dvwa_config_users.png)

DVWA connects to MySQL as root with no password. The users table holds unsalted MD5 hashes.
