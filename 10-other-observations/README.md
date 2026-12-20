# 10. Other observations

## Actions made directly on the server during the attack

Observation: user1 was created in a console and webshells.zip arrived without any web request.

Hypothesis: if someone used the administrator session, the profile keeps the opened folders, ShellBags in UsrClass.dat, and the started programs, UserAssist in NTUSER.DAT.

![ShellBags: Vboxsvr share opened at 07:14:22, DVWA folder at 07:20:31](captures/01_shellbags.png)

![UserAssist: Notepad, WordPad, cmd.exe and Computer Management](captures/02_userassist.png)

![data.txt created on 2 September at 09:32:42, content: hello](captures/03_data_txt.png)

![Administrator logons, type 2, and unlocks, type 7](captures/04_logons_admin.png)

![Failed logons during the attack, event 4625](captures/05_echecs_connexion.png)

Result: the administrator session was used during the attack, and several actions follow an action of 192.168.56.147 closely.

![Web attacker and server console, side by side](diagrams/console-vs-web.svg)

The other failure, at 06:00:41 with the disabled Guest account, comes from explorer.exe on the server. No link with the attack.

Someone on the server helped the attack: prepared a file read by the attacker, copied the webshells and fixed c99.php. The evidence does not say who.

## Internet Explorer history deleted just before the capture

In the USN journal, 28 file deletions happen on 2015-09-03 at 10:03:01, 64 seconds before the memory capture.

![28 Internet Explorer cache files deleted at 10:03:01](captures/06_purge_ie_avant_capture.png)

All these files come from the IE cache: DVWA pages, `xss_s[2].htm`, `192_168_56_102[1].htm`, scripts, images and the cookie `administrator@localhost[2].txt`. This is a browsing history deletion. FTK Imager starts 36 seconds later. The attacker was no longer connected and the session was unlocked at 10:02:53, eight seconds before. The deletion was made on the server, probably a handling mistake before acquisition. Evidence was lost.

## A second address: 192.168.56.102

![A page from 192.168.56.102 enters the IE cache with the trapped guestbook](captures/07_cache_ie_102.png)

At 07:03:41 the administrator browser opens the guestbook, xss_s, and at the same second a page from 192.168.56.102 enters its cache. Both copies were deleted at 10:03:01. The stored XSS probably loaded this page. The content cannot be recovered, the MFT entries were reused. The role of .102 is still open.

## Stored XSS payloads found in memory

![Guestbook XSS messages, in memory](captures/08_xss_stockee_ram.png)

![DVWA database recreated at 07:01:47 and 07:04:50](captures/09_reset_bdd_dvwa.png)

![Database resets by .147, 00:01:47 and 00:04:50 in UTC-7](captures/10_setup_post.png)

Memory holds the guestbook messages, two of them send the browser to 192.168.56.147: an iframe and a `window.location` script. On disk they are gone: the DVWA database was recreated twice by 192.168.56.147 itself. The attacker removed the stored XSS from disk. Memory keeps evidence the disk lost.

## The disk image was mounted after acquisition

![Deleted files left by ntfs-3g](captures/11_ntfs3g.png)

![Two versions of access.log, two MD5](captures/12_deux_accesslog_md5.png)

![Two lines differ, memory confirms the active version](captures/13_diff_et_ram.png)

The Apache log folder holds deleted copies named ntfs-3g, and many files have an access date of 2026-11-29. The image was mounted under Linux after acquisition. The two versions of access.log differ on two lines only: .147 in the active one, .102 in the copy. Memory, captured in 2015, holds the .147 line 86 times and the .102 line never. The active version is the right one. Access dates were not used.

## Windows logs marked DIRTY

file shows the three EVTX as DIRTY, closed without being flushed. To make sure the extraction did not cause it, the flag byte, offset 120, is read directly in the image, then the MD5 of the extracted file is compared to the one read in the image.

![DIRTY flag, value 1, read in the image](captures/14_evtx_dirty_flag.png)

![MD5 of the extracted Security.evtx](captures/15_evtx_dirty_md5_extrait.png)

![MD5 read in the image: identical](captures/16_evtx_dirty_md5_image.png)

Both MD5 are identical. The flag is in the original evidence.

## Activity after the incident

![Administrator logons on 12 September, after the memory capture](captures/17_logons_apres_capture.png)

The administrator logged on locally on 12 September at 18:10:24 and 18:19:18. The RDP key was changed at 18:18:22 the same day. The disk image was made after the memory capture and holds a little activity after the incident.

## user1 and hacker have the same password

![Same NT hash for user1 and hacker, different from the password seen in memory](captures/18_hashdump_md4.png)

![Password date equal to creation date for both accounts](captures/19_sam_pwd_reset.png)

user1 and hacker have the same NT hash, starting with 817875ce. An NT hash has no salt: two identical hashes mean the same password. An NT hash is the MD4 of the password in UTF-16LE: the value for the password seen in memory is different. Neither account changed its password after creation. Both were created with the same password, one in a console, one through the web.

## php_error_log uses Berlin time

![c99.php error at 07:19:32 UTC, then c99.php rewritten at 07:20:45](captures/20_php_error_berlin.png)

PHP writes errors in Berlin time, not in system time like Apache. The last error, 09:19:32 Berlin, is 07:19:32 UTC. At the same second access.log shows the call to c99.php by 192.168.56.147. The shell crashed, syntax error at line 2565. One minute later, at 07:20:45, the USN journal shows c99.php rewritten. In between, Notepad and WordPad were started on the server: this is where the shell was fixed.
