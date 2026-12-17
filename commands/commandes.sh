export E=~/FORENSIC/evidence
7z x -p"$P" -o$E ~/FORENSIC/incident-mem.7z
7z x -p"$P" -so ~/FORENSIC/incident-disk.7z | dd of=$E/incident-disk.raw bs=1M conv=sparse status=progress
ls -lh $E
du -sh $E

md5sum $E/incident-mem.raw
sha256sum $E/incident-mem.raw
stat -c "taille=%s" $E/incident-mem.raw
md5sum $E/incident-disk.raw
sha256sum $E/incident-disk.raw
stat -c "taille=%s" $E/incident-disk.raw

chmod 444 $E/incident-mem.raw $E/incident-disk.raw
ls -l $E

md5sum $E/incident-mem.raw $E/incident-disk.raw
ls -l $E

mmls $E/incident-disk.raw
fsstat -o 2048 $E/incident-disk.raw | head -8
fls -o 2048 $E/incident-disk.raw

grep -E "NTBuildLab|CSDVersion|SystemTime|Is64|NtMajor|NtMinor" vol/windows.info.txt
regripper -r hives/SYSTEM -p compname
regripper -r hives/SYSTEM -p timezone
regripper -r hives/SYSTEM -p termserv
regripper -r hives/SOFTWARE -p winver

grep -iE "PID|httpd" vol/windows.pstree.txt
cut -f1-3,9 vol/windows.pstree.txt | grep -vE "svchost|^\s*$"
awk -F"\t" '$7 ~ /LISTENING|ESTAB|CLOSE/ && $3 !~ /::/ {print $2,$3":"$4,$5":"$6,$7,$8,$9}' vol/windows.netscan.txt |
  sort -u | column -t

awk '{print $1}' extract/inode_42192 | sort | uniq -c | sort -rn
grep "^192.168.56.147 " extract/inode_42192 | awk -F'"' '{print $6}' | sort | uniq -c | sort -rn
grep ",192.168.56.147," plaso/apache_utc.csv | head -1 | cut -d, -f1-3
grep ",192.168.56.147," plaso/apache_utc.csv | tail -1 | cut -d, -f1-3

grep "^10\.20\.0\." extract/inode_42192 | awk -F'"' '{print $6}' | sort | uniq -c | sort -rn
grep ",10\.20\.0\." plaso/apache_utc.csv | head -1 | cut -d, -f1-3
grep ",10\.20\.0\." plaso/apache_utc.csv | tail -1 | cut -d, -f1-3
grep ",::1," plaso/apache_utc.csv | cut -d, -f1,3 | head -20

grep ",192.168.56.147," plaso/apache_utc.csv | grep "MSIE" | cut -d, -f1,3 | head -25

grep ",192.168.56.147,POST /dvwa/vulnerabilities/exec/" plaso/apache_utc.csv | cut -d, -f1,3,4
strings -a -n 6 $E/incident-mem.raw > mem_strings_ascii.txt
grep -a "ip=.*submit" mem_strings_ascii.txt | sort -u
grep -a "ip=.*submit" mem_strings_ascii.txt | sort -u | sed 's/+/ /g; s/%26/\&/g; s/%22/"/g; s/%2F/\//g'
grep -a "net+user" mem_strings_ascii.txt | sed 's/+/ /g; s/%26/\&/g'
grep -naE "password|HELPMSG" extract/inode_42723

grep ",192.168.56.147," plaso/apache_utc.csv | grep "fi/?page=" | cut -d, -f1,3

grep ",192.168.56.147," plaso/apache_utc.csv | grep "sqli/?id=" | grep -v sqlmap | cut -d, -f1,3 |
  sed 's/\.000000+00:00//; s/+/ /g; s/%/\x/g' | xargs -0 printf '%b'
grep "INTO%20OUTFILE" plaso/apache_utc.csv | cut -d, -f1,3 | sed 's/\.000000+00:00//; s/%/\x/g' |
  xargs -0 printf '%b' | cut -c1-180
grep -E "tmp[a-z]{5}\.php" plaso/apache_utc.csv | cut -d, -f1,3 | sed 's/\.000000+00:00//; s/+/ /g; s/%/\x/g' |
  xargs -0 printf '%b' | cut -c1-180

grep ",192.168.56.147," plaso/apache_utc.csv | grep -E "xss_(r|s)/" | grep -v MSIE | cut -d, -f1,3 |
  sed 's/\.000000+00:00//; s/+/ /g; s/%/\x/g' | xargs -0 printf '%b' | cut -c1-170

grep ",::1," plaso/apache_utc.csv | grep -E "xss|security" | cut -d, -f1,3 |
  sed 's/\.000000+00:00//; s/+/ /g; s/%/\x/g' | xargs -0 printf '%b' | cut -c1-170
ifind -o 2048 -n \
  "/Users/Administrator/AppData/Local/Microsoft/Windows/History/History.IE5/MSHist012015090120150902/index.dat" \
    $E/incident-disk.raw
icat -o 2048 $E/incident-disk.raw 42722 | strings -a | grep "192.168.56.147/?"

grep ",192.168.56.147," plaso/apache_utc.csv | grep -E "upload/|hackable/uploads/" | grep -v MSIE | cut -d, -f1,3,4 |
  sed 's/\.000000+00:00//; s/+/ /g; s/%/\x/g' | xargs -0 printf '%b'
grep "c99.php" plaso/apache_utc.csv | grep -v "act=img" | cut -d, -f1,2,3 |
  sed 's/\.000000+00:00//; s/+/ /g; s/%/\x/g' | xargs -0 printf '%b' | cut -c1-170

chainsaw search -q -t "Event.System.EventID: =4720" evtx/Security.evtx --jsonl | wc -l
chainsaw search -q -t "Event.System.EventID: =4732" evtx/Security.evtx --jsonl | wc -l
chainsaw search -q -t "Event.System.EventID: =4624" -t "Event.EventData.LogonType: =10" evtx/Security.evtx --jsonl |
  wc -l

regripper -r hives/SAM -p samparse | grep -E "^(Username|Account Created|Last Login Date|Login Count)"
regripper -r hives/SAM -p samparse | grep -A6 -E "Group Name +: (Administrators|Remote Desktop Users)"

grep -ahi "net .*user1" mem_strings_ascii.txt mem_strings_utf16.txt | cut -c1-200 | sort | uniq -c

cat iocs.yar
vol -q -f $E/incident-mem.raw windows.vadyarascan --yara-file iocs.yar > vol/vadyarascan.txt
awk -F"\t" '$2 ~ /^[0-9]+$/ {print $2, $5, $8, $9}' vol/vadyarascan.txt | sort | uniq -c | sort -k2n

chainsaw search -q -t "Event.System.EventID: =4624" --timestamp "Event.System.TimeCreated_attributes.SystemTime" \
  --from 2015-09-02T08:50:00 --to 2015-09-02T09:10:00 evtx/Security.evtx |
    grep -E "SystemTime:|TargetUserName:|LogonType:"

grep -E "phpshell|webshell|c99|abc" plaso/usn_utc.csv | grep -v "CLOSE$" | sed 's/\.[0-9]*+00:00//' | cut -c1-170

grep -iE "hackable/uploads/|DVWA/c99|DVWA/webshell" bodyfile.txt | mactime -b /dev/stdin -z UTC -d -y |
  cut -d, -f1,3,7,8
istat -z UTC -o 2048 $E/incident-disk.raw 62333 | head -30

icat -o 2048 $E/incident-disk.raw 62330 > extract/inode_62330
icat -o 2048 $E/incident-disk.raw 62331 > extract/inode_62331
icat -o 2048 $E/incident-disk.raw 62333 > extract/inode_62333
icat -o 2048 $E/incident-disk.raw 62334 > extract/inode_62334
icat -o 2048 $E/incident-disk.raw 62337 > extract/inode_62337
file extract/inode_623*
ffind -o 2048 $E/incident-disk.raw 60268
ffind -o 2048 $E/incident-disk.raw 12859
ffind -o 2048 $E/incident-disk.raw 229
cat extract/inode_62330
fold -w 160 extract/inode_62337 | head -8
7z l extract/inode_62331 | tail -6
md5sum extract/inode_62330 extract/inode_62331 extract/inode_62333 extract/inode_62334 extract/inode_62337

ifind -o 2048 -n /xampp/htdocs/DVWA/config/config.inc.php $E/incident-disk.raw
icat -o 2048 $E/incident-disk.raw 12861 | grep -E "db_(server|user|password)"
ifind -o 2048 -n /xampp/mysql/data/dvwa/users.ibd $E/incident-disk.raw
icat -o 2048 $E/incident-disk.raw 60388 | strings -n 8 | grep -oE "[a-z0-9]+[0-9a-f]{32}" | head

regripper -r hives/SOFTWARE -p uninstall
chainsaw search -q -t "Event.System.Provider_attributes.Name: MsiInstaller" evtx/Application.evtx |
  grep -E "SystemTime:|EventID:|Product"
chainsaw search -q -t "Event.System.EventID: =7045" evtx/System.evtx --jsonl | wc -l

grep -P "^\d+\t" vol/windows.malfind.txt | cut -f1,2,3,6 | sort -u

mkdir -p vol/pid2880
vol -q -f $E/incident-mem.raw -o vol/pid2880 windows.memmap --pid 2880 --dump > vol/pid2880/memmap.txt
strings -a -n 6 vol/pid2880/pid.2880.dmp > vol/pid2880_strings.txt
grep -nE "Evaling main meterpreter stage|msgsock = connect|stdapi_sys_config_getuid" vol/pid2880_strings.txt | head -8
grep -aoE "stdapi_[a-z_]+" vol/pid2880_strings.txt | sort | uniq -c | sort -rn | head -8

chainsaw search -q -t "Event.System.EventID: =4616" evtx/Security.evtx |
  grep -E "SystemTime:|PreviousTime:|NewTime:|ProcessName:"
mactime -b bodyfile.txt -d -y -z UTC 2015-09-03T07:10:00..2015-09-03T07:32:00 | grep -E "htdocs|Temp/" |
  grep -vE "sess_|Cookies|History" | cut -d, -f1,3,7,8

grep -E "^2015-09-03T10:0[0-4]" plaso/usn_utc.csv | grep -c FILE_DELETE
grep -E "^2015-09-03T10:0[0-4]" plaso/usn_utc.csv | grep FILE_DELETE | cut -d, -f2 | cut -d' ' -f1 | tr '\n' ' '

grep -E "192_168_56_102|xss_s\[2\]" plaso/usn_utc.csv | grep -E "FILE_CREATE$|FILE_DELETE" |
  sed -E 's/\.[0-9]+\+00:00//; s/ Update source: +Update reason:/ |/' | cut -c1-140

grep -aE "mtxMessage=" mem_strings_ascii.txt | sed 's/+/ /g; s/%/\x/g' | xargs -0 printf '%b' | sort -u
grep -E ",(users|guestbook)\.ibd .*FILE_CREATE$" plaso/usn_utc.csv | cut -c1-19,33-75 | uniq

fls -o 2048 -r -p $E/incident-disk.raw 43702 | grep -E "ntfs-3g|access.log"
icat -o 2048 $E/incident-disk.raw 59684 > extract/inode_59684
md5sum extract/inode_42192 extract/inode_59684
diff extract/inode_42192 extract/inode_59684 | cut -c1-120
grep -ac "^192.168.56.147 - - \[02/Sep/2015:04:18:19" mem_strings_ascii.txt
grep -ac "^192.168.56.102 - - \[02/Sep/2015:04:18:19" mem_strings_ascii.txt

icat -o 2048 $E/incident-disk.raw 42093 | od -An -j 120 -N 4 -t x4
md5sum evtx/Security.evtx
icat -o 2048 $E/incident-disk.raw 42093 | md5sum

chainsaw search -q -t "Event.System.EventID: =4624" --timestamp "Event.System.TimeCreated_attributes.SystemTime" \
  --from 2015-09-03T10:05:00 evtx/Security.evtx | grep -E "SystemTime:|TargetUserName:|LogonType:" | paste - - - |
    grep -v SYSTEM

vol -q -f $E/incident-mem.raw windows.registry.hashdump
printf '%s' 'S3rv@pwn!' | iconv -t UTF-16LE | openssl dgst -md4

grep -n "c99" extract/php_error_log
TZ=UTC date -d 'TZ="Europe/Berlin" 2015-09-03 09:19:32'
grep "00:19:32" extract/inode_42192 | cut -c1-120
grep "07:20:4" plaso/usn_utc.csv | grep c99 | cut -c1-170

cat usn_ram.sh
bash usn_ram.sh $E/incident-mem.raw tmpukudk.php tmpbiwuc.php tmpudvfh.php tmpbrjvl.php
ffind -o 2048 $E/incident-disk.raw 42732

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
grep -iE "PID|httpd" vol/windows.pstree.txt
mkdir -p vol/pid2880
vol -q -f $E/incident-mem.raw -o vol/pid2880 windows.memmap --pid 2880 --dump > vol/pid2880/memmap.txt
ls -lh vol/pid2880/
strings -a -n 6 vol/pid2880/pid.2880.dmp > vol/pid2880_strings.txt
wc -l vol/pid2880_strings.txt
strings -a -n 6 $E/incident-mem.raw > mem_strings_ascii.txt
strings -a -el -n 6 $E/incident-mem.raw > mem_strings_utf16.txt
ls -lh mem_strings_*.txt; wc -l mem_strings_*.txt
mmls $E/incident-disk.raw
fsstat -o 2048 $E/incident-disk.raw | head -8
fls -o 2048 $E/incident-disk.raw
fls -o 2048 -r -m C: -p $E/incident-disk.raw > bodyfile.txt
mactime -b bodyfile.txt -d -z UTC > timeline.csv
wc -l bodyfile.txt timeline.csv
head -3 timeline.csv
ifind -o 2048 -n /xampp/apache/logs/access.log $E/incident-disk.raw
ifind -o 2048 -n /xampp/apache/logs/error.log $E/incident-disk.raw
ifind -o 2048 -n /xampp/php/logs/php_error_log $E/incident-disk.raw
ifind -o 2048 -n /Windows/System32/config/SAM $E/incident-disk.raw
ifind -o 2048 -n /Windows/System32/config/SYSTEM $E/incident-disk.raw
ifind -o 2048 -n /Windows/System32/config/SOFTWARE $E/incident-disk.raw
ifind -o 2048 -n /Windows/System32/winevt/Logs/Security.evtx $E/incident-disk.raw
ifind -o 2048 -n /Windows/System32/winevt/Logs/System.evtx $E/incident-disk.raw
ifind -o 2048 -n /Windows/System32/winevt/Logs/Application.evtx $E/incident-disk.raw
icat -o 2048 $E/incident-disk.raw 42192 > extract/inode_42192
icat -o 2048 $E/incident-disk.raw 42723 > extract/inode_42723
icat -o 2048 $E/incident-disk.raw 60477 > extract/php_error_log
icat -o 2048 $E/incident-disk.raw 18491 > hives/SAM
icat -o 2048 $E/incident-disk.raw 18499 > hives/SYSTEM
icat -o 2048 $E/incident-disk.raw 18496 > hives/SOFTWARE
icat -o 2048 $E/incident-disk.raw 42093 > evtx/Security.evtx
icat -o 2048 $E/incident-disk.raw 42091 > evtx/System.evtx
icat -o 2048 $E/incident-disk.raw 42092 > evtx/Application.evtx
file hives/* evtx/* extract/*
wc -l extract/inode_42192 extract/inode_42723
plaso-log2timeline --status_view none --parsers text/apache_access --storage-file plaso/apache.plaso \
  extract/inode_42192
plaso-log2timeline --status_view none --parsers usnjrnl --partitions all --vss_stores none --storage-file \
  plaso/usn.plaso ~/FORENSIC/evidence/incident-disk.raw
plaso-pinfo plaso/apache.plaso | grep -A4 "per parser"
plaso-pinfo plaso/usn.plaso | grep -A4 "per parser"
plaso-psort -a -o dynamic --output_time_zone UTC --fields \
  datetime,ip_address,http_request,http_response_code,http_response_bytes,http_request_user_agent -w \
    plaso/apache_utc.csv plaso/apache.plaso
plaso-psort -a -o dynamic --output_time_zone UTC --fields datetime,message -w plaso/usn_utc.csv plaso/usn.plaso
wc -l plaso/apache_utc.csv plaso/usn_utc.csv
