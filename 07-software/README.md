# 7. What software was installed, and by whom

The attacker installed no software. Only PHP scripts were dropped, run by the PHP already on the server.

| Software | Installed UTC | By |
|----------|---------------|----|
| Visual C++ 2008 Redistributable | 2015-08-23 21:43 | The administrator, for XAMPP |
| XAMPP 5.6.11 | 2015-08-23 21:44 | The administrator |
| VirtualBox Guest Additions | Virtual machine setup | The administrator |

These were installed more than a week before the attack. To confirm, the Windows logs are searched for MSI installs and new services.

![Software installed on the server](captures/01_reg_uninstall.png)

![Only one MSI install: Visual C++ 2008 on 23 August](captures/02_msi.png)

![No service installed, event 7045](captures/03_services_7045.png)

FTK Imager appears in the process list, but it was started from the VirtualBox share `\\Vboxsvr\101` by the response team, without installation. See the process tree in [system context](../03-system-context).
