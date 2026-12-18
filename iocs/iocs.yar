rule net_user_cmds { strings: $a="net user user1" ascii wide nocase $b="net+user+hacker" ascii $c="net localgroup \"Remote Desktop Users\" user1" ascii wide nocase $d="Remote+Desktop+Users%22+hacker" ascii condition: any of them }

rule attacker_ip { strings: $a="192.168.56.147" ascii wide condition: $a }

rule meterpreter { strings: $a="metsrv" ascii wide nocase $b="stdapi_" ascii $c="ReflectiveLoader" ascii $d="msgsock" ascii condition: any of them }
