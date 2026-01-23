# Chapter Five

## Volatility commands
```
vol.py --file memory.img --profile="PROFILE" pslist
vol.py --file memory.img --profile="PROFILE" psscan
vol.py --file memory.img --profile="PROFILE" modscan
vol.py procdump --dump-dir="C:\ir" -p 1204 -f "MEM_IMG" --profile=" PROFILE"
```

```
# After installation, use any of these methods:
source ~/.bashrc 					
# Ensure that the path is updated (export PATH="$HOME/.local/bin:$PATH")
vol3 -h                                     # Global command
vol3 -f memory.vmem windows.pslist          # Analyze memory dump
source ~/volatility3/activate_volatility.sh # Activate environment
```

## Collection Command Set : Step Five: Collect Local System State Data
NOTE: you will want results as affected users and from an elevated prompt.
```
whoami /all 
whoami /groups /fo csv > c:\ir\groups.csv
whoami /groups
whoami /priv

whoami /claims (only works w/ AD)
whoami /fqdn   (only works w/ AD)
whoami /upn    (only works w/ AD)

ipconfig /all
ipconfig /allcompartments /all
ipconfig /all | find /i "Physical Address"
ipconfig /all | find /i "IPv4 Address" 

netstat -n -a -o -b
netstat –n -r
netstat -v -b

net use
net session
net view \\127.0.0.1
nbtstat -S

arp –a

netsh wlan show interfaces
netsh wlan show all
netsh interface ipv4 show tcpconnections

wmic nicconfig get description, IPAddress, MACaddress

getmac /v /fo list
netstat -a -n -o 5 | findstr 445
ipconfig /displaydns

more %SystemRoot%\System32\Drivers\etc\hosts
netsh interface ipv4 show route
netstat -r
route print
wmic process list
wmic process list status
wmic process list memory
wmic process get commandline
wmic job list brief
wmic process get name,parentprocessid,processed

wmic /output:c:\IR\wmic_pl.txt process get /all  /format:csv
wmic  /output:c:\IR\wmic_pl_cl.txt process get commandline  /format:csv
wmic process where name="WINWORD.EXE" list full

wmic /output:c:\IR\winword_exe.txt process where name="WINWORD.EXE" list full
wmic process where processid=2696 list full

wmic process where processid=8492 get name,commandline,parentprocessid, processid

tasklist /fo table /nh
tasklist /v    (details w/ user)
tasklist /m    (shows proc + DLL’s)
tasklist /svc  (simple process list)
tasklist /v /fo csv > c:\ir\tasklist_v.csv

(for /f "delims=" %A in ('tasklist /v /fo csv') do @echo “%date% %time%",%A) > c:\ir\tasklist_v_time.csv

wmic startup list brief  (domain client only)

schtasks /query /fo table
dir "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"
dir "%ALLUSERSPROFILE%\Microsoft\Windows\Start Menu\Programs\Startup"

reg query "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft \Windows\CurrentVersion\Run"
reg query "HKEY_CURRENT_USER\SOFTWARE\Microsoft\ Windows\CurrentVersion\Run"
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\ Microsoft\Windows\CurrentVersion\Run"

net start 
tasklist /svc
services.msc (GUI)
sc query
sc query state=all
wmic service list config

sc query type= interact
sc query | findstr "SERVICE_NAME" & for /f "tokens=2" %i in ('sc query ^| findstr "SERVICE_NAME"') do @echo %i & sc qc %i | findstr "BINARY_PATH_NAME"

for /f "tokens=2" %i in ('sc query state^=all ^| findstr "SERVICE_NAME"') do @echo Service: %i & sc qc %i | findstr "BINARY_PATH_NAME" & echo
eventvwr (GUI)
wevtutil 
wevtutil qe security /f:text
wevtutil epl SECURITY C:\ir\%COMPUTERNAME%.security.evtx

wevtutil epl Microsoft-Windows-Sysmon/Operational C:\ir\%COMPUTERNAME%.sysmon.evtx

Note: this is plain text information. It can be searched, but isn’t easily consumable in a downstream process.
lusrmgr (graphical tool)

net users
net localgroup administrators

net group administrators (DC’s)
cmdkey /list
schtasks /query /fo table

xcopy \\servername\sharename$\*.* /S /L /H /D:mm-dd-yyyy | more
for /R c:\ %i in (*) do @if %~zi gtr 20971520 echo %i %~zi
To be precise: 20971520 is 20 MB. 
 systeminfo > c:\ir\systeminfo.txt

wmic csproduct get name
wmic bios get serialnumber

systeminfo | findstr /B /C:"OS Name" /C:"OS Version" (search for specifics, Takes several seconds to run)

dism /online /get-features 

reg query HKEY_LOCAL_MACHINE\software \microsoft\windows\currentversion\run
```
