# 12. Indicators, recommendations and conclusion

## Indicators of compromise

| Type | Value | Role | Source |
|------|-------|------|--------|
| IP | 192.168.56.147 | Attacker, command server | access.log, memory |
| IP:port | 192.168.56.147:5656/tcp | Meterpreter reverse shell | phpshell2.php |
| IP | 192.168.56.102 | Page loaded by the administrator browser, role still open | USN |
| User-Agent | sqlmap/1.0-dev-nongit-20150902 | SQL injection | access.log |
| User-Agent | Python-urllib/2.7 | Upload of the sqlmap files | access.log |
| User-Agent | Iceweasel 38.2, Kali Linux | Attacker browser | access.log |
| URL | `/dvwa/hackable/uploads/phpshell.php?cmd=` | Webshell | access.log |
| URL | `/dvwa/c99.php?act=cmd` | c99 webshell | access.log |
| URL | /dvwa/hackable/uploads/phpshell2.php | Meterpreter stager | access.log |
| URL | `/tmp[a-z]{5}.php` | sqlmap os-shell files | access.log |
| File | phpshell.php, MD5 3f64cb2915e30a41e8287e978f59dd07 | Webshell | disk |
| File | phpshell2.php, MD5 21044ad5efffff3748b46d597d294978 | PHP Meterpreter | disk |
| File | c99.php, MD5 86a5679e047b1629832a4cbd89d5ebb7 | Webshell | disk |
| File | webshell.php, MD5 5594112b531660654429f8639322218b | Webshell | disk |
| File | webshells.zip, MD5 147ded74a67ea18edc99bdbf2ffd1e45 | Webshell archive | disk |
| Account | hacker, RID 1006 | Added account | SAM |
| Account | user1, RID 1005 | Added account | SAM, memory |
| Cookie | `PHPSESSID=gt9jmpq3k9h0hbtrpiqgrj0nc0` | Stolen administrator session | IE history |
| Memory | `Evaling main meterpreter stage`, `msgsock` | Meterpreter stage | httpd.exe 2880 |
| Log | The password does not meet the password policy requirements | net user tries | error.log |

The YARA rules are in [iocs/iocs.yar](../iocs/iocs.yar).

## Recommendations

### Immediate actions

- Isolate the server from the network and block 192.168.56.147 on the firewall. Identify the machine 192.168.56.102
- Delete the accounts hacker and user1. Change the passwords of the administrator, of MySQL root and of DVWA
- Keep a copy of the webshells as evidence, then remove them from the server
- Find out who used the administrator session on 2 and 3 September. Examine the VirtualBox share `\\Vboxsvr\101`, then remove it
- Rebuild the server from a clean image. With administrator rights, the attacker could have hidden other backdoors the analysis did not find

### Root fixes

| Finding | Recommendation |
|---------|----------------|
| DVWA, an application full of flaws, is reachable from the network | Remove DVWA or block access to it. Audit every web application before going live |
| Apache runs in the administrator session | Run Apache and MySQL as services, with a dedicated low privilege account |
| A PHP file uploaded to uploads can run | Block PHP in this folder, disable system, exec and shell_exec |
| MySQL root has no password, file writing allowed | Set a password, remove the FILE privilege used by INTO OUTFILE |
| DVWA passwords stored as unsalted MD5 | Use a modern salted hash |
| Outgoing connection to port 5656 allowed | Block unexpected outgoing connections |
| Windows Server 2008 SP1 and XAMPP 5.6 are outdated | Update the system and the web stack |
| Account auditing disabled | Enable account auditing 4720, 4732 and process auditing 4688, centralise logs |
| IE history deleted just before acquisition | Train the response team to change nothing on the machine before acquisition |

## Conclusion

Crossing memory, disk and logs rebuilds the whole attack and answers all questions. Two points stay open: who was acting directly on the server during the attack, and the role of 192.168.56.102.

The evidence was not changed during the analysis: the hashes are identical at the start and at the end. The causes are known and avoidable: a vulnerable application left online, a too permissive configuration, website running with administrator rights, MySQL with no password, PHP allowed in uploads, and console access to the server during the attack. No unknown flaw was used. Fixing the configuration, controlling who accesses the server and rebuilding it will prevent this scenario.
