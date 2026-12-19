# 8. What kind of shellcode was used

The shellcode is a PHP Meterpreter reverse TCP, php/meterpreter/reverse_tcp from Metasploit, connecting to 192.168.56.147:5656. It is not machine code. It is PHP code loaded by phpshell2.php and run with eval inside the Apache process httpd.exe, PID 2880.

## No machine code injection

windows.malfind looks for code injected in processes.

![malfind: nothing in httpd.exe](captures/01_malfind.png)

httpd.exe does not appear. The areas found in other processes are normal Windows cases. This points to interpreted code, PHP, not machine code.

## The Meterpreter stage in Apache memory

The memory of process 2880 was dumped in [data collection](../02-collection). It is searched for typical Meterpreter strings.

![PHP Meterpreter stage in the memory of httpd.exe](captures/02_meterpreter_ram.png)

Result:

- `Evaling main meterpreter stage`, the variable `msgsock` which is the connection to the attacker, and `phpshell2.php(1) : eval()'d code`
- stdapi_registry, stdapi_fs, stdapi_net and stdapi_sys: the stdapi extension was loaded. It gave access to the registry, files, network and processes
- the YARA rule meterpreter only matches in PID 2880, see [user accounts](../05-user-accounts)
- phpshell2.php itself holds the address 192.168.56.147 and the port 5656, see [attacker traces](../06-attacker-traces)

At capture time, no connection is open to 192.168.56.147: the Meterpreter session was already over.
