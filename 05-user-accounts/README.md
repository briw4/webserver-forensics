# 5. How many users were added, and how

Two local accounts were added, then put in the Remote Desktop Users group.

| Account | RID | Created UTC | Method |
|---------|-----|-------------|--------|
| user1 | 1005 | 2015-09-02 09:05:06 | cmd.exe console in the administrator session |
| hacker | 1006 | 2015-09-02 09:05:25 | Command injection through the website |

## The accounts in the SAM database

The first step is to look for account creation events 4720, group change 4732 and RDP logon 4624 type 10. There are none: account auditing is not enabled on this server. So the SAM hive is read directly with RegRipper.

![No account creation, group change or RDP logon event](captures/01_chainsaw_evenements.png)

![SAM accounts: user1 and hacker, never logged on](captures/02_sam_comptes.png)

![Remote Desktop Users: 1006 hacker and 1005 user1](captures/03_sam_groupes.png)

Both accounts were never used to log on. The group was changed at 09:19:24, three seconds after the injection POST of 09:19:21 that held `net localgroup`.

## How hacker was created

The injection POST arrives at 09:05:22 and the account appears at 09:05:25. The three second gap is the ping that runs before the command. The only full command found in memory is `net user hacker hacker /add`, but hacker is not the account password. The successful command is not in memory, but this timing makes the command injection the very likely origin of the account.

## How user1 was created

No web request arrives at 09:05:06. So the name user1 is searched in memory.

![Commands that created user1, in memory](captures/04_user1_ram.png)

![net user commands for user1 and hacker](captures/05_net_user_ram.png)

Three commands were typed for this account: `net user user1 user1 /add` and twice `net user user1 S3rv@pwn! /add`. None of these passwords is the account password. The commands are in UTF-16, with the prompt `C:\Users\Administrator>`. This is the buffer of a cmd.exe console opened directly on the server.

## YARA pivot: which process holds the commands

YARA rules are written from the indicators found so far, then run on memory with Volatility. The rules are in [iocs/iocs.yar](../iocs/iocs.yar).

![The YARA rules](captures/06_iocs_yar.png)

![Which process holds which indicator](captures/07_yara_pivot.png)

The user1 commands are in csrss.exe, PID 524. This process keeps the console history of session 1, the administrator session. The logs also show a local logon, type 2, of the administrator at 09:00:57, four minutes before user1 was created.

![Local logon of the administrator at 09:00:57](captures/08_logon_admin.png)

## Conclusion

user1 was created from a console on the server, not from the web. It was created 19 seconds before hacker, added to the same group, and with the same password, see [other observations](../10-other-observations). The person on the server and the web attacker knew the same password. The link with the attack is strong. Who was on the server is not proven: the attacker with access to the machine, or another person.
