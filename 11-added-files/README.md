# 11. Bonus: files and folders added

The inode is written as entry-sequence. The sequence goes up each time Windows reuses an MFT entry.

| Path | MFT inode | Proof, UTC |
|------|-----------|------------|
| C:/xampp/htdocs/DVWA/hackable/uploads/phpshell.php | 62330-1 | USN rename 2015-09-03 07:10:15, upload POST at the same second |
| C:/xampp/htdocs/DVWA/webshells.zip | 62331-1 | USN creation 07:14:48 |
| C:/xampp/htdocs/DVWA/webshells/ folder | 62332-1 | USN creation 07:14:51 |
| C:/xampp/htdocs/DVWA/c99.php | 62333-1 | USN creation 07:14:51, moved 07:14:57, changed 07:20:45 |
| C:/xampp/htdocs/DVWA/webshell.php | 62334-1 | USN creation 07:14:51, moved 07:14:57 |
| C:/xampp/htdocs/DVWA/hackable/uploads/abc/ folder | 62335-1 | USN creation 07:17:58, `phpshell.php?cmd=mkdir abc` |
| C:/Users/Administrator/AppData/Local/Temp/c99.php | 62337-1 | USN creation 07:20:14, entry reused later |
| `C:/Users/Administrator/AppData/Local/Temp/c99 (2).php` | 62338-1 | USN creation 07:20:14, deleted |
| C:/xampp/htdocs/DVWA/hackable/uploads/phpshell2.php | 62337-2 | USN rename 07:31:30, called at 07:31:54 |
| C:/xampp/htdocs/tmpukudk.php, deleted | 62326-41 | USN in memory: created 2015-09-02 11:25:52, deleted 11:26:23 |
| C:/xampp/htdocs/tmpbiwuc.php, deleted | 62327-41 | USN in memory: created 11:25:53, deleted 11:26:23 |
| C:/xampp/htdocs/tmpudvfh.php, deleted | 60478-3 | USN in memory: created 2015-09-03 06:52:24, deleted 06:59:38 |
| C:/xampp/htdocs/tmpbrjvl.php, deleted | 62328-29 | USN in memory: created 06:52:24, deleted 06:59:38 |
| C:/Users/Administrator/data.txt | 60464-1 | Created 2015-09-02 09:32:42 on the server, read by the LFI |
| `C:/xampp/tmp/sess_*`, about 1 850 files | one per file | Created 2015-09-02 between 11:15 and 11:19 by sqlmap requests |
| C:/xampp/mysql/data/dvwa/ db.opt, users, guestbook | 60386 to 60390 | Recreated 2015-09-03 at 07:04:50 by the reset from .147 |
| Accounts user1 and hacker, SAM hive | RID 1005 and 1006 | Created 2015-09-02 at 09:05:06 and 09:05:25 |

![PHP session files created each minute by sqlmap, 11:15 to 11:19](captures/01_sess_sqlmap.png)

![DVWA database files recreated at 07:04:50](captures/02_base_dvwa.png)

## Finding the inode of the deleted sqlmap files

The USN journal on disk only goes back to 2015-09-03 06:52, so it does not hold the files of 2 September. But the memory dump still holds pieces of this journal. Each USN record has a fixed format: the file name in UTF-16, and 60 bytes earlier the MFT number, the sequence, the parent folder, the date and the reason. No Volatility plugin reads these records in memory, so a small script was written with only grep, od and date: [scripts/usn_ram.sh](../scripts/usn_ram.sh).

![The usn_ram.sh script](captures/03_script_usn_ram.png)

The screenshot shows the first version of the script, with comments in French. The version in [scripts/usn_ram.sh](../scripts/usn_ram.sh) has no comments.

![sqlmap files and their MFT numbers](captures/04_usn_ram_resultat.png)

![Parent folder 42732: /xampp/htdocs](captures/05_ffind_parent.png)

The dates found, creation 0x100, rename 0x2000, deletion 0x200, are exactly those of the Apache log. The result also matches the disk: these MFT entries were reused right after with a higher sequence, 62327-45, 60478-4 and 62328-30.
