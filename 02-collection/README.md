# 2. Data collection

Each tool is run once and its output is saved to a file. The analysis in the next sections works on these files.

Tools: Volatility 3 2.28.2, The Sleuth Kit, strings, plaso 20260119, chainsaw 2.17.1, RegRipper 3.0, on Kali Linux.

## Memory: Volatility 3

One output file per plugin.

```
vol -q -f $E/incident-mem.raw windows.info     > vol/windows.info.txt
vol -q -f $E/incident-mem.raw windows.pslist   > vol/windows.pslist.txt
vol -q -f $E/incident-mem.raw windows.pstree   > vol/windows.pstree.txt
vol -q -f $E/incident-mem.raw windows.cmdline  > vol/windows.cmdline.txt
vol -q -f $E/incident-mem.raw windows.netscan  > vol/windows.netscan.txt
vol -q -f $E/incident-mem.raw windows.malfind  > vol/windows.malfind.txt
vol -q -f $E/incident-mem.raw windows.svcscan  > vol/windows.svcscan.txt
vol -q -f $E/incident-mem.raw windows.dlllist  > vol/windows.dlllist.txt
vol -q -f $E/incident-mem.raw windows.handles  > vol/windows.handles.txt
vol -q -f $E/incident-mem.raw windows.filescan > vol/windows.filescan.txt
```

These commands print nothing on screen. The outputs are in [results/volatility](../results/volatility).

## Memory of the Apache process

Apache runs as two processes: 2796 is the parent, 2880 does the work. The memory of 2880 is dumped, then its text strings are extracted.

```
mkdir -p vol/pid2880
vol -q -f $E/incident-mem.raw -o vol/pid2880 windows.memmap --pid 2880 --dump > vol/pid2880/memmap.txt
```

![The two Apache processes: 2796 and 2880](captures/01_pstree_httpd_pid.png)

![Memory file of process 2880: 215 MB](captures/02_ls_dump_pid2880.png)

![808 351 strings from process 2880](captures/03_strings_pid2880.png)

## Memory: text of the whole dump

```
strings -a -n 6 $E/incident-mem.raw > mem_strings_ascii.txt
strings -a -el -n 6 $E/incident-mem.raw > mem_strings_utf16.txt
```

![Size and line count of the strings files](captures/04_strings_ram_verif.png)

## Disk: file list and timeline

fls lists every file of the disk with its dates. mactime sorts this list by date, in UTC.

```
fls -o 2048 -r -m C: -p $E/incident-disk.raw > bodyfile.txt
mactime -b bodyfile.txt -d -z UTC > timeline.csv
```

![134 070 files, 235 702 timeline lines](captures/05_wc_bodyfile_timeline.png)

![Start of the timeline](captures/06_head_timeline.png)

## Disk: targeted extraction

ifind gives the MFT inode of a path, icat extracts the file from that inode.

```
ifind -o 2048 -n /xampp/apache/logs/access.log $E/incident-disk.raw
icat -o 2048 $E/incident-disk.raw 42192 > extract/inode_42192
```

The same two commands are used for each file below. The table gives the inode found for each file.

| File | Inode | Saved as |
|------|-------|----------|
| access.log | 42192 | extract/inode_42192 |
| error.log | 42723 | extract/inode_42723 |
| php_error_log | 60477 | extract/php_error_log |
| SAM | 18491 | hives/SAM |
| SYSTEM | 18499 | hives/SYSTEM |
| SOFTWARE | 18496 | hives/SOFTWARE |
| Security.evtx | 42093 | evtx/Security.evtx |
| System.evtx | 42091 | evtx/System.evtx |
| Application.evtx | 42092 | evtx/Application.evtx |

Check of the extracted files:

![File types, the three EVTX are marked DIRTY](captures/07_verif_extraction_file.png)

![7 716 lines in access.log, 45 in error.log](captures/08_verif_extraction_wc.png)

## Logs in UTC: plaso

Apache writes local time, UTC-7. Everything else is in UTC. plaso converts access.log and the NTFS USN journal to UTC.

![plaso reads access.log](captures/09_plaso_apache.png)

![plaso reads the USN journal](captures/10_plaso_usn.png)

![7 716 Apache events](captures/11_plaso_verif_apache.png)

![12 370 USN events](captures/12_plaso_verif_usn.png)

The `-a` option of plaso-psort is needed. Without it, plaso drops events it sees as duplicates: a first try gave 6 244 lines instead of 7 717.

![The two psort commands, with -a](captures/13_psort_commandes.png)

![access.log exported, 0 duplicates removed](captures/14_psort_apache.png)

![USN journal exported, 0 duplicates removed](captures/15_psort_usn.png)

![7 717 and 12 371 lines, header included](captures/16_psort_verif_wc.png)

The exports are in [results/plaso](../results/plaso).
