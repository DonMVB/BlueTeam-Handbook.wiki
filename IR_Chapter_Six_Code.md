# Chapter Six: Windows Host Analysis with PowerShell 

## Enable WinRM on a stand alone system
This is a non trivial process. In the example, the IP is used. This technique should only be used when there is no option - such as enabling WinRM in the domain. Note that this will not work when an adapter is Public. WinRM refuses to create an HTTPS listener or open the firewall rule if any active network adapter is marked Public. 
```
try {
    Enable-PSRemoting -Force
    Write-Host "WinRM is now enabled."
    $hn = "IP-or-HOSTNAME-HERE"
    $cs = "Cert:\LocalMachine\My"
    $cert = New-SelfSignedCertificate `
              -DnsName $hn -CertStoreLocation $cs
    $tp = $cert.Thumbprint
    Write-Host "Self-signed certificate created. Thumbprint: $tp"
    # WSMan requires {KEY="VALUE";KEY="VALUE"} syntax
    $A = "{Hostname=`"$hn`";CertificateThumbprint=`"$tp`"}"
    Write-Host $A
    winrm create `
      winrm/config/Listener?Address=*+Transport=HTTPS `
      $A
    Write-Host "WinRM HTTPS listener configured using $tp"
    New-NetFirewallRule `
      -Name "WinRM HTTPS" `
      -DisplayName "WinRM HTTPS" `
      -Protocol TCP `
      -LocalPort 5986 `
      -Direction Inbound `
      -Action Allow
    Write-Host "Firewall rule now allows WinRM HTTPS on port 5986."
}
catch {
    Write-Error "An error occurred: $_"
}
```
If you need to detect and change adapters from Public to Private, this script can be used.
```
# WinRM Pre‑Check: Detect Public adapters and offer remediation

Write-Host "Checking network profiles..."

$profiles = Get-NetConnectionProfile

$public = $profiles | Where-Object {
    $_.NetworkCategory -eq "Public"
}

if (-not $public) {
    Write-Host "No Public adapters detected. System is ready."
    return
}

Write-Host "`nThe following adapters are set to Public:`n"
$public | Format-Table Name, InterfaceAlias, InterfaceIndex, NetworkCategory

Write-Host "`nWinRM HTTPS cannot be configured while any adapter is Public."
Write-Host "You may switch them to Private or Domain."

$choice = Read-Host "`nChange all Public adapters to Private? (Y/N)"

if ($choice -match '^[Yy]$') {
    foreach ($p in $public) {
        Write-Host "Changing '$($p.Name)' to Private..."
        Set-NetConnectionProfile `
            -InterfaceIndex $p.InterfaceIndex `
            -NetworkCategory Private
    }
    Write-Host "`nAll Public adapters changed to Private."
}
else {
    Write-Host "`nNo changes made. WinRM HTTPS may still fail."
}
```
## Example of using WimRM with a standalone.
```
$dest = "192.168.1.97"
# Create session options and persistent session
$opts = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck

$session = New-PSSession -ComputerName $dest -Port 5986 -UseSSL -SessionOption $opts -Credential (Get-Credential)

# Run commands and save output to files
Invoke-Command -Session $session -ScriptBlock { Get-ComputerInfo } | `
   Out-File "Get-ComputerInfo.txt"
Invoke-Command -Session $session -ScriptBlock { Get-Process } | `
   Out-File "Get-Process.txt"
Invoke-Command -Session $session -ScriptBlock { Get-Service } | `
   Out-File "Get-Service.txt"
Invoke-Command -Session $session -ScriptBlock { Get-NetAdapter } | `
   Out-File "Get-NetAdapter.txt"
Remove-PSSession $session
Write-Host "Output saved to files: Get-ComputerInfo.txt, Get-Process.txt, Get-Service.txt, Get-NetAdapter.txt"
```
## Remove stand alone WinRM setup
```
Write-Host "Reverting WinRM HTTPS configuration..."

# Remove WinRM HTTPS listener
$ls = winrm enumerate winrm/config/Listener `
        | Select-String "Transport=HTTPS"

if ($ls) {
    Write-Host "Removing WinRM HTTPS listener..."
    winrm delete winrm/config/Listener?Address=*+Transport=HTTPS
} else {
    Write-Host "No HTTPS listener found."
}

# Remove firewall rule
$fw = Get-NetFirewallRule -DisplayName "WinRM HTTPS" `
        -ErrorAction SilentlyContinue

if ($fw) {
    Write-Host "Removing firewall rule..."
    Remove-NetFirewallRule -DisplayName "WinRM HTTPS"
} else {
    Write-Host "No firewall rule found."
}

# Remove self-signed certificates
Write-Host "Searching for WinRM self-signed certificates..."

$certs = Get-ChildItem Cert:\LocalMachine\My `
           | Where-Object {
               $_.Subject -match "CN=IP-or-HOSTNAME-HERE"
           }

if ($certs) {
    foreach ($c in $certs) {
        Write-Host "Removing certificate: $($c.Thumbprint)"
        Remove-Item "Cert:\LocalMachine\My\$($c.Thumbprint)"
    }
} else {
    Write-Host "No matching certificates found."
}

# Reset LocalAccountTokenFilterPolicy
Write-Host "Resetting LocalAccountTokenFilterPolicy..."

Set-ItemProperty `
  -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" `
  -Name "LocalAccountTokenFilterPolicy" `
  -Value 0 `
  -ErrorAction SilentlyContinue

# Disable WinRM
Write-Host "Disabling WinRM service..."
Disable-PSRemoting -Force

Write-Host "WinRM HTTPS configuration reverted."
```
## Commands to run commands on remote hosts

```
Single Target:
Invoke-Command -ComputerName TARGET -ScriptBlock `
     {‘Get-Process’}

Multiple Targets:
Invoke-Command -ComputerName TARGET1,TARGET2,TARGET3 `
     -ScriptBlock {‘Get-Process’}

Invoke-Command -Session $sessions -ScriptBlock {
  Get-Process | Select-Object ProcessName, Id, CPU, WS
} | Select-Object PSComputerName, ProcessName, Id, CPU, WS
```
```
$TARGET = "PC-157033"
$s = New-PSSession -ComputerName "$TARGET" `
     -Credential(Get-Credential)
Invoke-Command -Session $s -ScriptBlock {Get-Process} 	
```
##  Scripts to run commands on remote hosts
Run commands on systems defined in a CSV whth a colum named ComputerName
```
# Define the path to the input CSV file, 
# CSV needs a "ComputerName" column
$csv = "C:\Path\computers.csv"
$computers = Import-Csv $csv
$results = Invoke-Command `
  -ComputerName $computers.ComputerName `
  -ScriptBlock {
    $cn  = $env:COMPUTERNAME
    $rk  = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
    $itm = Get-ItemProperty -Path $rk
    foreach ($p in $itm.PSObject.Properties) {
        [PSCustomObject]@{
            ComputerName = $cn
            Name         = $p.Name
            Value        = $p.Value
        }
    }
}
$results | Format-Table -AutoSize
$results | Export-Csv `
  -Path "C:\Path\RunKeyResults.csv" `
  -TypeInformation
```

## Machine and OS Information

```
$ses = New-Object -ComObject Microsoft.Update.Session
$srch = $ses.CreateUpdateSearcher()

$q = "IsInstalled=1 and RebootRequired=0 and Type='Software'"
$res = $srch.Search($q)

foreach ($u in $res.Updates) {
    $u | Select `
      -Property LastDeploymentChangeTime, `
                Title, `
                Description, `
                IsPresent, `
                IsHidden
}
```
Search for files in a path created after a given date.
```
Get-ChildItem C:\data\* -Include *.exe -Recurse -ErrorAction SilentlyContinue | 
    Where-Object {$_.creationtime -gt "01/01/2025"} | 
    Select-Object -Property Name, DirectoryName, FullName, Extension, Length, `
    CreationTime, IsReadOnly | 
    export-csv -Path "c:\IR\exe_files.csv" -NoTypeInformation
```
To see file names, created time, modified time, and file size in MB rounded to two significant digits. Out-GridView for readability, but you can easily change that for | Export-CSV.
```
Get-ChildItem -Path C:\data -Recurse |
  Select-Object `
    Name, `
    @{Name="FullPath";Expression={$_.FullName}}, `
    @{Name="Size_In_MB";Expression={
        [math]::Round(($_.Length / 1MB),2)
    }}, `
    CreationTime, `
    LastWriteTime |
  Select-Object `
    Name, `
    FullPath, `
    Size_In_MB, `
    CreationTime, `
    LastWriteTime `
 | out-gridview 
```

## User Accounts, Groups, and Current Logins 

```
Get-LocalUser | select -Property Name, SID, `
    PrincipalSource, ObjectClass, Enabled, PasswordLastSet 
```

To find Microsoft accounts, which are common on Windows 11, use this.
```
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$base = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\" +
        "Authentication\Credential Providers\*\$sid\Usernames\*"

$uk = (Get-ChildItem $base).PSPath
$leafs = Get-ChildItem "$uk\*" |
         Split-Path -Leaf |
         Where-Object { $_ -eq 'MicrosoftAccount' }
if ($leafs) {
    $uk | Split-Path -Leaf
}
```
For account name and logon history, use this.
```
Get-WmiObject -Class Win32_LogonSession |            
foreach {            
 $ap = $_.AuthenticationPackage
 $ltype =$_.LogonType
 $data = $_                        
 $id = $data.__RELPATH -replace """", "'"            
 $q = "ASSOCIATORS OF {$id} WHERE ResultClass = Win32_Account"
 Get-WmiObject  -Query $q |
 select @{N="User";E={$($_.Caption)}},
        @{N="AuthPkg";E={$ap}}, @{N="LogonType";E={$ltype}}, `
        @{N="LogonTime";E={$data.ConvertToDateTime($data.StartTime)}}
} 
```
For locally defined users, there are a few options.
```
Get-WmiObject Win32_UserAccount -filter "LocalAccount=True" | `
Select-Object Domain,Name,SID,Disabled,LoginScript | ft

Get-CimInstance -ClassName Win32_UserAccount -Filter `
    'LocalAccount=True' |
    Select-Object Domain, Name, SID, Disabled, LoginScript |
    Format-Table
```
For locally defined user accounts, here are some options that show these accounts; they are not common in a domain configuration.
```
# WMI version
Get-WmiObject Win32_UserAccount `
  -Filter 'LocalAccount="True" AND Disabled="False"' |
  Select Domain, Name, SID, Disabled, LoginScript

# CIM version
Get-CimInstance Win32_UserAccount `
  -Filter 'LocalAccount="True" AND Disabled="False"' |
  Select Domain, Name, SID, Disabled, LoginScript 
```
You can also look for accounts that are enalbed and recently created with a litle date math.
```
Get-LocalUser | Where-Object {
    $_.Enabled -eq $true -and
    $_.PasswordLastSet -gt (Get-Date).AddDays(-60)
} | Format-Table Name, Description, PasswordLastSet
```
You can get local accounts, Microsoft Cloud accounts, and the principal source with this code.
```
$admins = Get-LocalGroupMember Administrators

$admins | ForEach-Object {

    $local = $_.Name
    $src   = $_.PrincipalSource
    $sid   = $_.SID.Value
    $cloud = ""

    if ($src -eq "MicrosoftAccount") {

        # Path 1: IdentityStore
        $p1 = "HKLM:\SOFTWARE\Microsoft\IdentityStore\" +
              "LogonCache\$sid"

        $u1 = (Get-ItemProperty $p1 `
              -ErrorAction SilentlyContinue).UserName

        # Path 2: Credential Providers
        $p2 = "HKLM:\SOFTWARE\Microsoft\Windows\" +
              "CurrentVersion\Authentication\" +
              "Credential Providers\*\$sid\Usernames\*"

        $u2 = (Get-ChildItem $p2 `
              -ErrorAction SilentlyContinue |
              Select -ExpandProperty PSChildName `
              -ErrorAction SilentlyContinue)

        if ($u1) { $cloud = $u1 }
        elseif ($u2) { $cloud = $u2 }
    }

    [PSCustomObject]@{
        LocalName        = $local
        CloudName        = $cloud
        PrincipalSource  = $src
    }
} | Format-Table -AutoSize
```
## Network Configuration for IPv4 and IPv6
```
Get-WmiObject -Class Win32_NetworkAdapterConfiguration -Filter `
   IPEnabled=TRUE | format-table  

Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter `
   IPEnabled=TRUE | format-table

Get-NetIPAddress | select-object AddressFamily, AddressState, `
   IPaddress, InterfaceAlias, PrefixLength, Type | Format-Table 
```
Windows 10 and 11 (Actually, Vista and forward) is dual IP stack enabled - IPv4 and IPv6. This code will get active addresses for both L3 protocols.
Note: IPv6 has an almost clinical addiction to updating the IPv6 Globally Unique IPv6 Address every 24 hours. If that is a permitted conifiguration, then the Globally Unique IPv6 address will be updated daily.
```
Get-CimInstance Win32_NetworkAdapterConfiguration `
  -Filter "IPEnabled=TRUE" |
  Select Description,
    @{ Name="IPv4"; Expression = {
         ($_.IPAddress |
           Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' }
         ) -join ", "
       }
    },
    @{ Name="IPv6"; Expression = {
         ($_.IPAddress |
           Where-Object { $_ -match ':' }
         ) -join ", "
       }
    } |
  Format-Table 
```
To get as much info as possible into a CSV, you know, like you want to be a data scientist but for Windows operating systems, use this.
```
$ts = (Get-Date).ToString("yyyyMMdd.HHmm")

$fn = "C:\ir\netadapter_$ts.csv"

Get-NetAdapter -Name "*" -IncludeHidden |
  Export-Csv -Path $fn
```
Here is some basic ASEP extraction code. There is a more complete script in the repository.
```
$HKSW  = "HKLM:\SOFTWARE"
$HKCUW = "HKCU:\SOFTWARE"
$RunKeyPaths = @(
  "$HKSW\Microsoft\Windows\CurrentVersion\Run",
  "$HKSW\Microsoft\Windows\CurrentVersion\RunOnce",
  "$HKSW\Microsoft\Windows\CurrentVersion\RunOnceEx",
  "$HKCUW\Microsoft\Windows\CurrentVersion\Run",
  "$HKCUW\Microsoft\Windows\CurrentVersion\RunOnce",
  "$HKCUW\Microsoft\Windows\CurrentVersion\RunOnceEx",
  "$HKSW\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
  "$HKSW\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
  "$HKSW\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
  "$HKCUW\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
)

foreach ($path in $RunKeyPaths) {
  Write-Host "Analyzing: $path"
  if (Test-Path $path) {
    try {
      $reg = Get-ItemProperty $path -ErrorAction Stop
      $props = $reg.PSObject.Properties.Name |
        Where-Object {
          $_ -notin @(
            'PSPath','PSParentPath','PSChildName',
            'PSDrive','PSProvider'
          )
        }
      if ($props.Count -gt 0) {
        foreach ($p in $props) {
          $val = $reg.$p
          Write-Host "  Name: $p"
          Write-Host "  Data: $val"
        }
      } else {
        Write-Host "  No startup entries found"
      }
    }
    catch {
      Write-Host "  Error: $($_.Exception.Message)"
    }
  } else {
    Write-Host "  Path does not exist: $path"
  }
  Write-Host "-----"
}
```
## Process Information
```

$ts = (Get-Date).ToString("yyyyMMdd.HHmm")
$fn = "C:\ir\procinfo_$ts.csv"

Get-WmiObject Win32_Process | select ProcessId, ParentProcessId, CreationDate, `
   ProcessName, Name, ExecutablePath, CommandLine | export-csv -path `
   $fn -NoTypeInformation  
```
You can get more complete process information and add in the user name. This code takes a while to run - it is not quick on Win 11.
```
$ts = (Get-Date).ToString("yyyyMMdd.HHmm")
$fn = "C:\ir\procinfo_$ts.csv"

Get-WmiObject Win32_Process |
  ForEach-Object {
    $u = $_.GetOwner()
    $user = if ($u) { "$($u.Domain)\$($u.User)" } else { "" }

    [PSCustomObject]@{
      ProcessId       = $_.ProcessId
      ParentProcessId = $_.ParentProcessId
      CreationDate    = $_.CreationDate
      ProcessName     = $_.ProcessName
      Name            = $_.Name
      ExecutablePath  = $_.ExecutablePath
      CommandLine     = $_.CommandLine
      UserName        = $user
    }
  } |
  Export-Csv -Path $fn -NoTypeInformation
```
Or you can use a different tecdhnique - self referencing lists. Merged WMI + Get‑Process with Domain\User + Missing‑PID Safety. Exception handling for GetOwner. Reasons for missing ownsers.  There is a commented out line ```# "$_.ExecutablePath"   # debug``` which you can uncomment if you want to see this running. 

Its like the "whole process tree enchalada" code. 
```
$ts = (Get-Date).ToString("yyyyMMdd.HHmm")
$fn = "C:\ir\procinfo_$ts.fullproc.csv"

$wmi = Get-WmiObject Win32_Process
$pro = Get-Process
$map = @{}

function Get-AppXFromServerName {
  param($cmd)

  if (-not $cmd) { return "" }

  $ok = $cmd -match "-ServerName:([^\.]+)"
  if (-not $ok) { return "" }

  $sv = $Matches[1]

  $pk = Get-AppxPackage -AllUsers |
    Where-Object {
      $_.PackageFamilyName -match $sv
    }

  if (-not $pk) { return "Unknown AppX package" }

  $nm = $pk | Select-Object -ExpandProperty Name
  return ($nm -join ";")
}

$wmi | ForEach-Object {

  $usr = ""
  $why = ""

  try {
    $o = $_.GetOwner()
    if ($o) {
      $usr = "$($o.Domain)\$($o.User)"
    }
  }
  catch { $why = "GetOwner failed" }

  if (-not $usr) {
    if ($_.ProcessId -lt 5) {
      $why = "System process"
    }
    elseif (-not $_.ExecutablePath) {
      $why = "No token"
    }
    elseif ($_.Name -match "defender|av|security") {
      $why = "Protected process"
    }
    elseif (-not $why) {
      $why = "Unknown"
    }
  }

  $wmiId = [int]$_.ProcessId
  $cmd   = $_.CommandLine
  $img   = $_.ExecutablePath
  $appx  = Get-AppXFromServerName $cmd
  # "$_.ExecutablePath"   # debug
  $map[$wmiId] = @{
    User = $usr
    Cmd  = $cmd
    Img  = $img
    Why  = $why
    AppX = $appx
  }
}

$rows = $pro | ForEach-Object {

  $id = $_.Id
  $n  = $_.Name

  $u = if ($map.ContainsKey($id)) {
    $map[$id].User
  } else { "" }

  $c = if ($map.ContainsKey($id)) {
    $map[$id].Cmd
  } else { "" }

  $i = if ($map.ContainsKey($id)) {
    $map[$id].Img
  } else { "" }

  $w = if ($map.ContainsKey($id)) {
    $map[$id].Why
  } else { "No WMI data" }

  $x = if ($map.ContainsKey($id)) {
    $map[$id].AppX
  } else { "" }

  [PSCustomObject]@{
    ProcessId   = $id
    Name        = $n
    User        = $u
    ImagePath   = $i
    CommandLine = $c
    Reason      = $w
    AppXPackage = $x
  }
}
$rows | Export-Csv -Path $fn -NoTypeInformation
```
If you need to get some run time information, you can use Get Process information with CPU and memory details. This example also introduces specific width formatting so you can more precisely control the layout. 
```
Get-Process | Select-Object Name, Id, `
   @{Label="CPU";Expression={$_.CPU}}, `
   @{Label="Mem(MB)";
     Expression={[math]::Round($_.PrivateMemorySize64/1MB,2)}}, `
   Description | 
   Format-Table `
     @{Expression="Name";Width=25}, `
     @{Expression="Id";Width=8}, `
     @{Expression="CPU";Width=10}, `
     @{Expression="Mem(MB)";Width=10}, `
     @{Expression="Description";Width=40}
```
## Files and Directories 
The script below creates a list of extensions and then uses a foreach loop in the search process. 
```
$searchPath = "C:\data” # Change to target directory

# Define Microsoft Office-related extensions
$officeExtensions = @("*.doc", "*.docx", "*.xls", "*.xlsx", `
     "*.ppt", "*.pptx", "*.one", "*.pst", "*.ost")

# Search for each extension
$results = foreach ($ext in $officeExtensions) {
    Get-ChildItem -Path $searchPath -Recurse -Filter $ext `
        -File -ErrorAction SilentlyContinue | ForEach-Object {
        try {
            $acl = Get-Acl $_.FullName
            [PSCustomObject]@{
                FullPath      = $_.FullName
                CreationTime  = $_.CreationTime
                LastWriteTime = $_.LastWriteTime
                Owner         = $acl.Owner
            }
        } catch {
            Write-Warning "Could not access file: $($_.FullName)"
        }
    }
}
$results | Format-Table -AutoSize
```
Here are a few a a starting place script to searching files on a specific drive.  Thexe values  needs to be adjusted based on the case: Drive Letter, Date, and file suffix. 
```
$searchPath = "C:\data” # Change to target directory
Get-ChildItem -Path $searchPath -Recurse -Filter *.ps1 -File `
    -ErrorAction SilentlyContinue | ForEach-Object {
    try {
        $acl = Get-Acl $_.FullName
        [PSCustomObject]@{
            FullPath        = $_.FullName
            CreationTime    = $_.CreationTime
            LastWriteTime   = $_.LastWriteTime
            Owner           = $acl.Owner
        }
    } catch {
        Write-Warning "Could not access file: $($_.FullName)"
    }
}  
```

```
Get-ChildItem C:\* -Include *.exe -Recurse -ErrorAction SilentlyContinue | Where-Object {$_.creationtime -gt "01/01/2025"} | Select-Object -Property Name, DirectoryName, FullName, Extension, Length, CreationTime, IsReadOnly | export-csv -Path "c:\IR\exe_files.csv" 
```
Microsoft Office extensions? We gotcah covered - just fix the path.
```
$searchPath = "C:\data” # Change to target directory

# Define Microsoft Office-related extensions
$officeExtensions = @("*.doc", "*.docx", "*.xls", "*.xlsx", `
     "*.ppt", "*.pptx", "*.one", "*.pst", "*.ost")

# Search for each extension
$results = foreach ($ext in $officeExtensions) {
    Get-ChildItem -Path $searchPath -Recurse -Filter $ext `
        -File -ErrorAction SilentlyContinue | ForEach-Object {
        try {
            $acl = Get-Acl $_.FullName
            [PSCustomObject]@{
                FullPath      = $_.FullName
                CreationTime  = $_.CreationTime
                LastWriteTime = $_.LastWriteTime
                Owner         = $acl.Owner
            }
        } catch {
            Write-Warning "Could not access file: $($_.FullName)"
        }
    }
}
$results | Format-Table -AutoSize
```
Directory sizes? No problem.
```
$path = "C:\data" # Change to target directory
Get-ChildItem -Path $path -Directory | ForEach-Object {
    $folder = $_.FullName
    $size = (Get-ChildItem -Path $folder -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
    [PSCustomObject]@{
        Directory = $_.Name
        Size_MB    = "{0:N2}" -f ($size / 1MB)
    }
} | Sort-Object SizeMB -Descending | Format-Table -AutoSize 
```
## Shares and Currently Open Server-Side Files

```
Get-CimInstance -ClassName Win32_Share |
   Select-Object @{Name='PSComputerName'; 
      Expression={$env:COMPUTERNAME}}, `
         Name, Path, Description 
```
```
# exclude bare directories with the notlike slash
Get-SmbOpenFile |
    Where-Object { $_.Path -notlike "*\" } |   
    Select-Object ClientComputerName,
         @{Name='FileName';Expression={Split-Path `
            $_.Path -Leaf}}, Path, FileId
```
```
Get-SmbOpenFile | select ClientComputerName, Path |
   where-object {$_.path -notlike “*SYSVOL*” }
```
On a client system, you can see connections to a server, but you do not normally get the file name. 
```
# Path to Sysinternals Handle.exe program (change for your environment)
$handlePath = "C:\sysinternals\handle.exe"
# Run Handle.exe with command line option to filter to SMB redirector (\Device\Mup)
$rawHandles = & $handlePath \Device\Mup /accepteula

# Parse Handle output into structured objects
$parsedHandles = foreach ($line in $rawHandles) {
    # Match lines with PID and a file path under \Device\Mup
    if ($line -match 'pid:\s*(\d+).*File.*\\Device\\Mup\\(.+)$') {
        [PSCustomObject]@{
            PID      = $matches[1]
            FilePath = $matches[2]
        }
    }
}

# Get SMB open files
$smbFiles = Get-SmbOpenFile | Select-Object ClientComputerName, Path, FileId
# Correlate SMB open files with Handle output
$report = foreach ($smb in $smbFiles) {
    $match = $parsedHandles | Where-Object { $_.FilePath -like "*$($smb.FileName)*" -or $_.FilePath -like "*$($smb.Path)*" }
    if ($match) {
        [PSCustomObject]@{
            ClientComputer = $smb.ClientComputerName
            SharePath      = $smb.Path
            FileId         = $smb.FileId
            PID            = $match.PID
            FileHandle     = $match.FilePath
        }
    }
}

# Display results
$report | Format-Table -AutoSize
#And export to CSV 
$report | Export-Csv -Path "C:\Temp\SmbHandleReport.csv" -NoTypeInformation
```
Client system information:
```
On a client system, you can see connections to a server, but you do
not normally get the filename:

# Path to Sysinternals Handle.exe program (change for
# your environment)
$handlePath = "C:\bin\handle.exe"
# Run Handle.exe with command line option to filter to SMB
# redirector (\Device\Mup)
$rawHandles = & $handlePath \Device\Mup /accepteula

# Parse Handle output into structured objects
$parsedHandles = foreach ($line in $rawHandles) {
    # Match lines with PID and a file path under \Device\Mup
    if ($line -match 'pid:\s*(\d+).*File.*\\Device\\Mup\\(.+)$') {
        [PSCustomObject]@{
            PID      = $matches[1]
            FilePath = $matches[2]
        }
    }
}

# Get SMB open files
$smbFiles = Get-SmbOpenFile | Select-Object `
   ClientComputerName, Path, FileId

# Correlate SMB open files with Handle output
$report = foreach ($smb in $smbFiles) {
    $match = $parsedHandles | Where-Object { `
       $_.FilePath -like "*$($smb.FileName)*" -or `
       $_.FilePath -like "*$($smb.Path)*" }
    if ($match) {
        [PSCustomObject]@{
            ClientComputer = $smb.ClientComputerName
            SharePath      = $smb.Path
            FileId         = $smb.FileId
            PID            = $match.PID
            FileHandle     = $match.FilePath
        }
    }
}

# Display results
$report | Format-Table -AutoSize
#And export to CSV 
$report | Export-Csv -Path "C:\IR\SmbHandleReport.csv" `
   -NoTypeInformation
 ```
To see which directories are shared with which access, you can run the following code.
```
Get-SmbShare | ForEach-Object {
    $share = $_
    $sddl = $share.SecurityDescriptor
    try {
        # Convert SDDL string to a 
  # CommonSecurity  Descriptor object
        $sd = New-Object System.Security.AccessControl.CommonSecurityDescriptor $false, $false, $sddl

        # Pull out the current access rules
        $accessRules = $sd.DiscretionaryAcl | ForEach-Object {
            $sid = New-Object System.Security.Principal.SecurityIdentifier $_.SecurityIdentifier
            $account = try {
                $sid.Translate([System.Security.Principal.NTAccount]).Value
            } catch {
                $sid.Value
            }

            [PSCustomObject]@{
                ShareName     = $share.Name
                Path          = $share.Path
                Description   = $share.Description
                ShareType     = $share.ShareType
                Identity      = $account
                AccessType    = $_.AceType
                Rights        = $_.AccessMask
            }
        }
        $accessRules
    } catch {
        Write-Warning "Could not parse security descriptor for share: $($share.Name)"
    }
} | Format-Table -AutoSize
```
Combine the output of the Sysinternals handle.exe command with output from Get-SmbOpenFile to see open files by name.
```
# Path to Sysinternals Handle.exe program 
# (change for your environment)
$handlePath = "C:\sysinternals\handle.exe"

# Run Handle.exe with command line option to 
# filter to SMB redirector (\Device\Mup)
$rawHandles = & $handlePath \Device\Mup /accepteula

# Parse Handle output into structured objects
$parsedHandles = foreach ($line in $rawHandles) {
    # Match lines with PID and a file path under \Device\Mup
    if ($line -match 'pid:\s*(\d+).*File.*\\Device\\Mup\\(.+)$') {
        [PSCustomObject]@{
            PID      = $matches[1]
            FilePath = $matches[2]
        }
    }
}

# Get SMB open files
$smbFiles = Get-SmbOpenFile | Select-Object ClientComputerName, `
     Path, FileId

# Correlate SMB open files with Handle output
$report = foreach ($smb in $smbFiles) {
    $match = $parsedHandles | Where-Object { $_.FilePath -like `
       "*$($smb.FileName)*" -or $_.FilePath -like "*$($smb.Path)*" }
    if ($match) {
        [PSCustomObject]@{
            ClientComputer = $smb.ClientComputerName
            SharePath      = $smb.Path
            FileId         = $smb.FileId
            PID            = $match.PID
            FileHandle     = $match.FilePath
        }
    }
}

# Display results
$report | Format-Table -AutoSize
#And export to CSV 
$report | Export-Csv -Path "C:\Temp\SmbHandleReport.csv" `
   -NoTypeInformation
```
## WMI
See whats up with WMI
```
Get-WMIObject -Namespace root\Subscription -Class `
     __EventFilter 
Get-WMIObject -Namespace root\Subscription -Class `
     CommandLineEventConsumer 
Get-WMIObject -Namespace root\Subscription -Class `
     __FilterToConsumerBinding 
```
Get namespaces
```
function Get-WmiNamespaces {
    param (
        [string]$Namespace = "root"
    )
    Get-CimInstance -Namespace $Namespace -ClassName `
       __Namespace -ErrorAction SilentlyContinue | `
        ForEach-Object {
            $childNamespace = "$Namespace\$($_.Name)"
            $childNamespace
            Get-WmiNamespaces -Namespace $childNamespace
        }
}
Get-WmiNamespaces
```
Intterrogate the WMI common locations for malicious activity
```
$namespacesToCheck = @(
    "root\subscription",
    "root\cimv2",
    "root\default",
    "root\wmi",
    "root\security",
    "root\Microsoft\Windows\Defender"
)
$results = @()
foreach ($ns in $namespacesToCheck) {
    Write-Host "`nChecking namespace: $ns" -ForegroundColor Cyan

    # Checking for Event Filters
    try {
        $filters = Get-CimInstance -Namespace $ns -ClassName `
             __EventFilter -ErrorAction Stop
        foreach ($f in $filters) {
            $results += [PSCustomObject]@{
                Namespace = $ns
                Type      = "EventFilter"
                Name      = $f.Name
                Query     = $f.Query
            }
        }
    } catch {}

    # Checking for Consumers (generic and subclasses)
    try {
        $consumers = Get-CimInstance -Namespace $ns -Query `
           "SELECT * FROM __EventConsumer" -ErrorAction Stop
        foreach ($c in $consumers) {
            $results += [PSCustomObject]@{
                Namespace = $ns
                Type      = "EventConsumer"
                Name      = $c.Name
                Class     = $c.__Class
            }
        }
    } catch {}

    # Checking for Filter-to-Consumer Bindings
    try {
        $bindings = Get-CimInstance -Namespace $ns -ClassName `
            __FilterToConsumerBinding -ErrorAction Stop
        foreach ($b in $bindings) {
            $results += [PSCustomObject]@{
                Namespace = $ns
                Type      = "Binding"
                Filter    = $b.Filter
                Consumer  = $b.Consumer
            }
        }
    } catch {}
}
$results | Format-Table -AutoSize	# display the results 
```
## Physical Drives 
Olivia Newtron Bomb would be thrilled at this if she wrote PowerShell, eh?
```
Get-WMIObject win32_logicaldisk | 
   Format-Table Name, FileSystem, VolumeName, Size, Freespace 
```
```
get-wmiobject win32_logicaldisk | 
select Name,FileSystem,VolumeName, 
   @{n="Size / GB";e={[math]::truncate($_.size / 1GB)}},
   @{n="Free GB"; e={[math]::Truncate($_.Freespace / 1GB) }} `
| Format-Table 
```
## Mapped drives
```
Get-PSDrive -PSProvider FileSystem | Where-Object `
     { $_.DisplayRoot -like '\\*' } | 
     Select-Object Name, Root, Used, Free
```
List mapped drives for all users (likely only use this server side).
```
Write-Host "Listing mapped drives for all users."
$hku = "Registry::HKEY_USERS"
try {
  $sids = Get-ChildItem -Path $hku -ErrorAction Stop |
    Where-Object {
      $_.Name -match '^HKEY_USERS\\S-\d-\d+-(\d+-){1,14}\d+$'
    }
}
catch {
  Write-Error "Cannot access HKEY_USERS: $_"
  exit
}

foreach ($sid in $sids) {

  $sidPath = $sid.PSPath
  $userName = try {
    $sidObj = New-Object `
      System.Security.Principal.SecurityIdentifier `
      ($sid.PSChildName)

    $sidObj.Translate(
      [System.Security.Principal.NTAccount]
    ).Value
  }
  catch {
    "User ($($sid.PSChildName)) is not known."
  }
    $netPath = "$sidPath\Network"
    try {
    $drives = Get-ChildItem -Path $netPath -ErrorAction Stop

    foreach ($d in $drives) {
      $ltr = $d.PSChildName
      $rp  = (Get-ItemProperty -Path $d.PSPath).RemotePath
      Write-Output "$userName - Drive $ltr  $rp"
    }
  }
  catch {
    Write-Warning "No mapped drives / access denied for $userName"
  }
}
```
## Registry Export
Just what is Mozilla up to? Hmmm?
```
Remove-PSDrive M
New-PSDrive -Name "M" -PSProvider "Registry" -Root `
     "HKLM:\SOFTWARE\Mozilla"
Get-ChildItem -recurse "M:" | select Name, ValueCount  
```
Interested in adding type information and the date the key was last changed? We gotcha!
```
New-PSDrive -Name "M" -PSProvider "Registry" `
  -Root "HKLM:\SOFTWARE\Mozilla" `
  -ErrorAction SilentlyContinue

$regPath = "M:\"
$out = "C:\IR\Mozilla_Registry_export.txt"

function Export-RegistryContent {
  param([string]$Path)

  try {
    Add-Content -Path $out -Value "`n[$Path]"

    $props = Get-ItemProperty -Path $Path `
      -ErrorAction SilentlyContinue

    foreach ($p in $props.PSObject.Properties) {

      if ($p.Name -notin @(
        "PSPath","PSParentPath","PSChildName",
        "PSDrive","PSProvider"
      )) {

        $val = $p.Value
        $typ = if ($val -ne $null) {
          $val.GetType().Name
        } else {
          "Null"
        }

        $ts = (Get-Date).ToUniversalTime().ToString(
          "yyyy-MM-dd HH:mm:ss 'UTC'"
        )

        Add-Content -Path $out `
          -Value "$($p.Name) = $val  (Type=$typ  Time=$ts)"
      }
    }

    $subs = Get-ChildItem -Path $Path `
      -ErrorAction SilentlyContinue |
      Where-Object { $_.PSIsContainer }

    foreach ($s in $subs) {
      Export-RegistryContent -Path $s.PSPath
    }
  }
  catch {
    Add-Content -Path $out `
      -Value "Error accessing $Path : $_"
  }
}

if (Test-Path $out) {
  Remove-Item $out
}

Export-RegistryContent -Path $regPath

Write-Host "Registry export finished. Saved to: $out"
```
## Scheduled Tasks
There are some shorter code fragments in the book - but if you are going to get scheduled tasks, you really want all of the meta data and the <action>*</action> node. There can be a variety of nodes under <action>, so this code just pulls out whatever is there. During IR, it is enough to just read the block. Trying to write code to deal with the variety of <action> nodes makes this really complex. We want speed, after all.
```
$tasks = Get-ScheduledTask

foreach ($t in $tasks) {
  try {
    $info = Get-ScheduledTaskInfo `
      -TaskName $t.TaskName `
      -TaskPath $t.TaskPath `
      -ErrorAction Stop

    $raw = Export-ScheduledTask `
      -TaskName $t.TaskName `
      -TaskPath $t.TaskPath `
      -ErrorAction Stop

    $xml = [xml]$raw
    $reg = $xml.Task.RegistrationInfo

    $author = $reg.Author
    $date   = $reg.Date
    $desc   = $reg.Description
    $doc    = $reg.Documentation
    $src    = $reg.Source
    $ver    = $reg.Version
    $state  = $info.State
    $name   = $t.TaskName
    $path   = $t.TaskPath

    Write-Output "/**************************************/"
    Write-Output " Author       : $author"
    Write-Output " Date         : $date"
    Write-Output " Description  : $desc"
    Write-Output " Documentation: $doc"
    Write-Output " Source       : $src"
    Write-Output " TaskName     : $name"
    Write-Output " TaskPath     : $path"
    Write-Output " Version      : $ver"
    Write-Output " State        : $state"

    $act = $xml.Task.Actions

    if ($act -eq $null) {
      Write-Output "# No <Actions> node found."
      continue
    }
    $sw = New-Object System.IO.StringWriter
    $xw = New-Object System.Xml.XmlTextWriter($sw)
    $xw.Formatting = "Indented"
    $act.WriteTo($xw)
    $xw.Flush()
    $sw.ToString() | Write-Output
  }
  catch {
    Write-Warning `
      "Cannot process task '$($t.TaskName)': $($_.Exception.Message)"
  }
}
```
## Active Network Connections
Want to replace NetStat? POSH can do it.
```
Get-NetTCPConnection | Where-Object { $_.State -eq `
   'Established' } | Format-Table -AutoSize 
```
With very specific formatting as well - and more output (because we need more output!)
```
function Get-NetworkStatistics {

  $props = @(
    'Protocol','LocalAddress','LocalPort',
    'RemoteAddress','RemotePort','State',
    'ProcessName','PID'
  )

  netstat -ano |
    Select-String -Pattern '\s+(TCP|UDP)' |
    ForEach-Object {

      $it = $_.Line.Split(
        " ",[System.StringSplitOptions]::RemoveEmptyEntries
      )

      if ($it[1] -notmatch '^\[::') {

        $la = $it[1] -as [ipaddress]
        if ($la.AddressFamily -eq 'InterNetworkV6') {
          $lAddr = $la.IPAddressToString
          $lPort = $it[1].Split(']:')[-1]
        }
        else {
          $lAddr = $it[1].Split(':')[0]
          $lPort = $it[1].Split(':')[-1]
        }

        $ra = $it[2] -as [ipaddress]
        if ($ra.AddressFamily -eq 'InterNetworkV6') {
          $rAddr = $ra.IPAddressToString
          $rPort = $it[2].Split(']:')[-1]
        }
        else {
          $rAddr = $it[2].Split(':')[0]
          $rPort = $it[2].Split(':')[-1]
        }

        $pn = (Get-Process -Id $it[-1] `
          -ErrorAction SilentlyContinue).Name

        New-Object PSObject -Property @{
          PID           = $it[-1]
          ProcessName   = $pn
          Protocol      = $it[0]
          LocalAddress  = $lAddr
          LocalPort     = $lPort
          RemoteAddress = $rAddr
          RemotePort    = $rPort
          State         = if ($it[0] -eq 'TCP') { $it[3] } else { $null }
        } | Select-Object -Property $props
      }
    }
}

Get-NetworkStatistics |
  Format-Table `
    @{Label='Protocol';Width=8;Expression={$_.Protocol}}, `
    @{Label='LocalAddress';Width=22;Expression={$_.LocalAddress}}, `
    @{Label='LPort';Width=6;Expression={$_.LocalPort}}, `
    @{Label='RemoteAddress';Width=22;Expression={$_.RemoteAddress}}, `
    @{Label='RPort';Width=6;Expression={$_.RemotePort}}, `
    @{Label='State';Width=12;Expression={$_.State}}, `
    @{Label='ProcessName';Width=20;Expression={$_.ProcessName}}, `
    @{Label='PID';Width=6;Expression={$_.PID}}
```
To get the command line - here is the code. 
```
$hdr = (
  "LocalAddress`tLocalPort`tRemoteAddress`tRemotePort`t" +
  "State`tOwningProcess`tCommandLine"
)

$path = "C:\IR\Net_Cons.tsv"

$hdr | Out-File -FilePath $path

Get-NetTCPConnection |
  Where-Object { $_.State -eq 'Established' } |
  ForEach-Object {

    $opid = $_.OwningProcess

    $ci = Get-CimInstance Win32_Process `
      -Filter "ProcessID = $opid" |
      Select-Object -ExpandProperty CommandLine

    $ln = $_.LocalAddress
    $lp = $_.LocalPort
    $rn = $_.RemoteAddress
    $rp = $_.RemotePort
    $st = $_.State
    $cl = $ci

    "$ln`t$lp`t$rn`t$rp`t$st`t$opid`t$cl"
  } |
  Out-File -Append -FilePath $path
```
Not happy with that? Want the user name too? How about some IPv6 Normalization? Process creation time? 
This is best effort attempt to add the user name to the network connection. 
```
$hdr = (
  "LocalAddress`tLocalPort`tRemoteAddress`tRemotePort`t" +
  "State`tOwningProcess`tOwner`tCreated`tCommandLine"
)

$path = "C:\IR\Net_Cons.tsv"

$hdr | Out-File -FilePath $path

function Get-Owner {
  param([int]$pnum)

  try {
    $p = Get-Process -Id $pnum -ErrorAction Stop
    $h = $p.Handle
    $wi = New-Object `
      System.Security.Principal.WindowsIdentity($h)
    return $wi.User.Translate(
      [System.Security.Principal.NTAccount]
    ).Value
  }
  catch {}

  try {
    $w = Get-WmiObject Win32_Process `
      -Filter "ProcessId=$pnum"
    $o = $w.GetOwner()
    if ($o.User) {
      return "$($o.Domain)\$($o.User)"
    }
  }
  catch {}

  try {
    $sid = (Get-Process -Id $pnum `
      -ErrorAction Stop).GetOwnerSid()
    return $sid.Translate(
      [System.Security.Principal.NTAccount]
    ).Value
  }
  catch {}

  return "Unknown"
}

function Norm-IP {
  param($v)
  if ($v -match '^\[(.+)\]:(\d+)$') {
    return @($Matches[1],$Matches[2])
  }
  $p = $v.Split(':')
  return @($p[0],$p[-1])
}

Get-NetTCPConnection |
  Where-Object { $_.State -eq 'Established' } |
  ForEach-Object {

    $opid = $_.OwningProcess

    $ci = Get-CimInstance Win32_Process `
      -Filter "ProcessID = $opid"

    $cl = $ci.CommandLine
    $ct = $ci.CreationDate
    $own = Get-Owner $opid

    $l = Norm-IP ($_.LocalAddress + ":" + $_.LocalPort)
    $r = Norm-IP ($_.RemoteAddress + ":" + $_.RemotePort)

    $ln = $l[0]
    $lp = $l[1]
    $rn = $r[0]
    $rp = $r[1]
    $st = $_.State

    "$ln`t$lp`t$rn`t$rp`t$st`t$opid`t$own`t$ct`t$cl"
  } |
  Out-File -Append -FilePath $path
```
## Installed Applications
A few different ways to get app info.
```
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, `
HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* | 
    Where-Object {$_.DisplayName} | 
    Select-Object DisplayName, DisplayVersion, Publisher, InstallDate | Sort-Object DisplayName 
```
And sizes
```
$sw = "HKLM:\Software\"
$reg1 = $sw+"Microsoft\Windows\CurrentVersion\Uninstall\*"
$reg2 = $sw+"Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"

Get-ItemProperty $reg1, $reg2 |
  Where-Object { $_.DisplayName } |
  Select-Object DisplayName, DisplayVersion, Publisher,
    @{Name="Size(MB)";Expression={[math]::Round($_.EstimatedSize/1024,2)}} |
  Sort-Object DisplayName 
```
Not forensically sound, but will provide a lot of information.
```
Get-CimInstance -ClassName Win32_Product |
    Select-Object Name, Version, Vendor, InstallDate |
    Sort-Object Name 
```
## Files Changed since a specific time
```
Get-ChildItem C:\data -recurse |
   select name, fullname, lastwritetime |
   where {$_.lastwritetime -gt "2025-01-01 12:00:00" } |
   Out-GridView   
```
```
$TargetDate=Get-Date "2025-01-01"
Get-ChildItem -path c:\data -Recurse -file -ErrorAction SilentlyContinue |
   Where-Object { $_.LastWriteTime -ge $TargetDate } | 
   select Length, CreationTime, LastWriteTime, FullName 
```
```

Get-ChildItem -Path C:\Data -ErrorAction SilentlyContinue `
  -Recurse |
  Sort-Object -Property Length -Descending |
  Format-Table -AutoSize -Wrap `
    @{Label="LastAccess";Expression={
      ($_.LastWriteTime).ToShortDateString()
    }}, `
    @{Label="SizeMB";Expression={
      "{0:N2}" -f ($_.Length/1MB)
    }}, `
    FullName
```
## Searching for Alternate Data Streams
```
# Find the user's profile path
$userProfile = [Environment]::GetFolderPath("UserProfile")

# Determine if OneDrive is in use
# $oneDrivePath = "$userProfile\OneDrive"
# $basePath = if (Test-Path $oneDrivePath) { $oneDrivePath } else { $userProfile }

# Look in the users Downloads directory
# $Downloads = "$userProfile\ Downloads "
# $basePath = if (Test-Path $Downloads) { $Downloads } else { $userProfile }

# Search for files with ADS; extract MOTW URLs
Get-ChildItem -Path $basePath -Recurse -Force -ErrorAction SilentlyContinue |
    Where-Object { -not $_.PSIsContainer } |
    ForEach-Object {
        try {
            $streams = Get-Item -Path $_.FullName -Stream * -ErrorAction Stop
            $zoneStream = $streams | Where-Object { $_.Stream -eq "Zone.Identifier" }
            if ($zoneStream) {
                $streamContent = Get-Content -Path $_.FullName -Stream "Zone.Identifier" -ErrorAction Stop
                $urlLine = $streamContent | Where-Object { $_ -match '^(ReferrerUrl|HostUrl)=' }
                if ($urlLine) {
                    [PSCustomObject]@{
                        File = $_.FullName
                        Stream = "Zone.Identifier"
                        URL = ($urlLine -replace '^(ReferrerUrl|HostUrl)=', '')
                    }
                }
            }
        } catch {
            Write-Verbose "Error processing $($_.FullName): $_"
        }
    } 
```
Below is an update of the prior script that gets more inforamtion, and scans every file under c:\users. That will capture the public directory as well.
```
# Find all user profile paths
$ups=Get-ChildItem C:\Users -Directory |
  Select-Object -ExpandProperty FullName

# Determine if OneDrive is in use
# $od="$u\OneDrive"
# $basePath=if(Test-Path $od){$od}else{$u}

# Look in the users Downloads directory
# $dl="$u\Downloads"
# $basePath=if(Test-Path $dl){$dl}else{$u}

# Default base path (all profiles)
$basePaths=$ups

# Search for files with ADS; extract MOTW URLs
foreach($bp in $basePaths){
  Get-ChildItem -Path $bp -Recurse -Force `
    -ErrorAction SilentlyContinue |
    Where-Object { -not $_.PSIsContainer } |
    ForEach-Object {
      try {
        $s=Get-Item -Path $_.FullName -Stream * `
          -ErrorAction Stop
        $z=$s|Where-Object{ $_.Stream -eq "Zone.Identifier" }
        if($z){
          $c=Get-Content -Path $_.FullName `
            -Stream "Zone.Identifier" -ErrorAction Stop
          $uL=$c|Where-Object{
            $_ -match '^(ReferrerUrl|HostUrl)='
          }
          if($uL){
            $h=Get-FileHash -Path $_.FullName `
              -Algorithm SHA256
            [PSCustomObject]@{
              File=$_.FullName
              Stream="Zone.Identifier"
              URL=($uL -replace '^(ReferrerUrl|HostUrl)=','')
              SizeMB=("{0:N2}" -f ($_.Length/1MB))
              Created=$_.CreationTime
              Modified=$_.LastWriteTime
              Accessed=$_.LastAccessTime
              Hash=$h.Hash
            }
          }
        }
      } catch {
        Write-Verbose "Error processing $($_.FullName): $_"
      }
    }
}
```
```
Get-ChildItem -path C:\ -recurse -ErrorAction SilentlyContinue |
     Where-Object { $_.Name -match '^*\.log$' } |
     Where {  Write-Host $_.FullName }
```
```
Get-ChildItem -Recurse -ea 0|
   Sort -descending -property length |
   Select -first 10 name, @{Name="Gigabytes"; `
   Expression={[Math]::round($_.length / 1GB, 2)}}
```
## USB Info on Windows 11
You can use the WMI interface for a more exhaustive list of all USB devices:
```
Get-WmiObject Win32_USBControllerDevice |%{[wmi]($_.Dependent)} |
Sort Description, DeviceID | ft Description,DeviceID -auto 
```
Or user this approach which is the cleanest way to get USB information on Windows 11:
```
Get-PnpDevice -Class USB |
  Sort-Object FriendlyName |
  Format-Table FriendlyName,InstanceId -AutoSize
```
## Volume Shadow Copy State
```
$volumes = gwmi Win32_Volume -filter "DriveType = '3'" -Property DeviceID,DriveLetter,Label  | sort {$_.DriveLetter}
$snapshots = gwmi Win32_ShadowCopy -Property ID, InstallDate, VolumeName
foreach ($volume in $volumes) {
   $drivesnaps = $snapshots | ? {$_.VolumeName -eq $volume.DeviceID } | sort InstallDate -descending
   $snapcount = [string] $drivesnaps.count
   $sinfo = $volume.DriveLetter
   $sinfo += " " + $volume.DeviceID
   $sinfo += " " + $volume.Label
   $sinfo += $snapcount
   write "Drive: $sinfo"
   #$snapcount
   foreach ($s in $drivesnaps ) {
      $s.InstallDate
   }
}  
```
Or get a whole lotta data about volume shadow copies
```
# Get all fixed volumes
$vols = Get-WmiObject Win32_Volume -Filter "DriveType=3" | Sort-Object DriveLetter

# Get all shadow copies
$snaps = Get-WmiObject Win32_ShadowCopy

# Map VSS context to friendly names
$writers = @{
    "ClientAccessible"         = "System Restore"
    "ClientAccessibleWriters"  = "App Writers"
    "FileShareBackup"          = "File Share Backup"
    "Persistent"               = "Persistent Shadow"
    "Volatile"                 = "Volatile Shadow"
    "Backup"                   = "Backup Writer"
}

# Collect results for table output
$results = @()

foreach ($v in $vols) {
    $ds = $snaps | Where-Object { $_.VolumeName -eq $v.DeviceID } | Sort-Object InstallDate -Descending

    if ($ds.Count -eq 0) {
        # Volume with no shadow copies
        $results += [PSCustomObject]@{
            DriveLetter = $v.DriveLetter
            VolumeID    = $v.DeviceID
            Label       = $v.Label
            ShadowID    = "-"
            InstallDate = "-"
            DevicePath  = "-"
            Context     = "-"
            Writer      = "-"
        }
    }
    else {
        foreach ($s in $ds) {
            $results += [PSCustomObject]@{
                DriveLetter = $v.DriveLetter
                VolumeID    = $v.DeviceID
                Label       = $v.Label
                ShadowID    = $s.ID
                InstallDate = $s.InstallDate
                DevicePath  = $s.DeviceObject
                Context     = $s.Context
                Writer      = $writers[$s.Context]
            }
        }
    }
}

# Display as a formatted table
$results | Sort-Object DriveLetter, InstallDate -Descending | Format-Table -AutoSize
```
## DNS Cache
```
$dnsRecordTypes = @{
  1   = "A"
  2   = "NS"
  5   = "CNAME"
  6   = "SOA"
  12  = "PTR"
  15  = "MX"
  16  = "TXT"
  28  = "AAAA"
  33  = "SRV"
  255 = "ANY"
}

Get-DnsClientCache |
  Select-Object Data, Name, TimeToLive,
    @{ Name = "Type"; Expression = {
        $t = [int]$_.Type
        if ($dnsRecordTypes.ContainsKey($t)) {
          $dnsRecordTypes[$t]
        } else {
          $t
        }
      }
    } 
```
## Windows Event logs
Get list of logs and sizes
```
Get-WinEvent -ListLog * | Where-Object { $_.RecordCount -gt 0 } | Select-Object LogName, RecordCount, LastWriteTime | Sort-Object -Property LogName 
```
```
$yesterday = (Get-Date).AddHours(-24)
Get-WinEvent -filterHashTable @{LogName='Application'; `
   StartTime=$yesterday} |
select ProviderName, ID  |
group-object -NoElement ProviderName, Id |
sort count | Format-Table -wrap -AutoSize
```
```
$yesterday = (Get-Date).AddHours(-24)

$ErrWarn4App = Get-WinEvent -FilterHashTable @{
  LogName   = 'Application','System'
  StartTime = $yesterday
} -ErrorAction SilentlyContinue |
  Select-Object TimeCreated,ProviderName,Id,
                LevelDisplayName,Message

$ErrWarn4App |
  Sort-Object TimeCreated |
  Format-Table -AutoSize
``
Here is the super wordy output version whcih produces two data sets. One is a basic table of values, the other is a nicely readable output of the message field.
```
$yesterday = (Get-Date).AddHours(-24)

$ErrWarn4App = Get-WinEvent -FilterHashTable @{
  LogName   = 'Application','System'
  StartTime = $yesterday
} -ErrorAction SilentlyContinue |
  Select-Object TimeCreated,
                ProviderName,
                Id,
                LevelDisplayName,
                Message

# Short table view
$ErrWarn4App |
  Sort-Object TimeCreated |
  Select-Object TimeCreated,
                ProviderName,
                Id,
                LevelDisplayName |
  Format-Table -AutoSize

# Full message view (no truncation)
$ErrWarn4App |
  Sort-Object TimeCreated |
  Format-List TimeCreated,Message
```
Want to update that one and save the data to a file? Oh yeah, keep readin.
```
$ts = Get-Date -Format "yyyyMMdd.HHmm"
$hn = $env:COMPUTERNAME

$shortFile = "C:\ir\$ts.$hn.short.txt"
$fullFile  = "C:\ir\$ts.$hn.full.txt"

$yesterday = (Get-Date).AddHours(-24)
$ErrWarn4App = Get-WinEvent -FilterHashTable @{
  LogName   = 'Application','System'
  StartTime = $yesterday
} -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, ProviderName,
                Id, LevelDisplayName, Message

$ErrWarn4App |
  Sort-Object TimeCreated | 
  Select-Object TimeCreated, ProviderName,
                Id, LevelDisplayName |
  Format-Table -AutoSize |
  Out-File $shortFile

$ErrWarn4App |
  Sort-Object TimeCreated |
  Format-List TimeCreated,Message |
  Out-File $fullFile
```
Here is a fun two part code chunk for the sec log. Get the log in plain text, and then extract the account names.
```
To extract the security log for the past 3 hours in plain text, perfect for quick searching:

Get-eventlog Security -after (get-date).addhours(-3) |
   Export-CSV C:\IR\seclog.csv
```
 Microsoft provides a spreadsheet that lists Security event IDs and their matching message text. The script  below performs several tasks. It pulls all events from  the Security log, reports the earliest and latest event  times, counts the events, and presents the results in a  Long Tail style summary.
```
# Define the path to the Excel file and worksheet name
$excelFile = "C:\ir\WindowsSecurityAuditEvents.xlsx"
$sheetName = "Security Audit Events"

# Retrieve total number of events in the Security log
$totalEvents = (Get-EventLog -LogName Security).Count

# Fetch all events from the Security log dynamically
$securityEventsRaw = Get-WinEvent -LogName Security

# Track the earliest and latest event timestamps
$earliestEvent = $securityEventsRaw |
  Sort-Object TimeCreated |
  Select-Object -First 1

$latestEvent = $securityEventsRaw |
  Sort-Object TimeCreated -Descending |
  Select-Object -First 1

# Group events by ID and count them
$securityEvents = $securityEventsRaw |
  Group-Object Id -NoElement |
  Sort-Object Count -Descending

# Load Excel COM object
$excel = New-Object -ComObject Excel.Application
$excel.Visible = $false
$workbook = $excel.Workbooks.Open($excelFile)
$worksheet = $workbook.Sheets.Item($sheetName)

# Get the range of Event IDs and Message Summaries
$row = 2
$eventData = @{}

while ($worksheet.Cells.Item($row,3).Value2) {
  # Column C = Event ID
  $rawID = $worksheet.Cells.Item($row,3).Value2
  $eventID = [int]($rawID -replace '\s','')

  # Column D = Message Summary
  $msg = $worksheet.Cells.Item($row,4).Value2

  $eventData[$eventID] = $msg
  $row++
}

# Display summary information
Write-Output "Total Events in Security Log: $totalEvents"

$early = $earliestEvent.TimeCreated
$late  = $latestEvent.TimeCreated

Write-Output "Earliest Event: $early"
Write-Output "Latest Event:   $late"
Write-Output ""
Write-Output "Event Breakdown:"
Write-Output ""

# Match event IDs and print summaries with count values
foreach ($event in $securityEvents) {
  $eventID = [int]$event.Name
  $count   = $event.Count

  if ($eventData.ContainsKey($eventID)) {
    $msg = $eventData[$eventID]
  } else {
    $msg = "No Match"
  }

  Write-Output "$eventID ($count occurrences): $msg"
}

# Cleanup
$workbook.Close($false)
$excel.Quit()

[System.Runtime.InteropServices.Marshal]::
  ReleaseComObject($worksheet) | Out-Null

[System.Runtime.InteropServices.Marshal]::
  ReleaseComObject($workbook) | Out-Null

[System.Runtime.InteropServices.Marshal]::
  ReleaseComObject($excel) | Out-Null
```
## Using the XML Overlay Method for Logins (Event ID 4624)
This code will produce 4624 details - user, logon type, src ip.
```
# Login type mapping
$LoginTypes = @{
   2  = "Interactive"
   3  = "Network"
   4  = "Batch"
   5  = "Service"
   7  = "Unlock"
   8  = "NetworkCleartext"
   9  = "NewCredentials"
   10 = "RemoteInteractive"
   11 = "CachedInteractive"
}

$Logins = Get-WinEvent -FilterHashtable @{
   LogName = 'Security'
   Id      = 4624
} |
   Where-Object {
      $xml = [xml]$_.ToXml()
      $user = $xml.Event.EventData.Data |
         Where-Object { $_.Name -eq 'TargetUserName' } |
         Select-Object -ExpandProperty '#text'
      $user -notmatch '^(SYSTEM|ANONYMOUS LOGON)$'
   } |
   Select-Object TimeCreated,
      @{
         Name = "UserName"
         Expression = {
            $xml = [xml]$_.ToXml()
            $u = $xml.Event.EventData.Data |
               Where-Object { $_.Name -eq 'TargetUserName' } |
               Select-Object -ExpandProperty '#text'
            if ($u -match '\$$') {
               "MACHINE:$u"
            } else {
               $u
            }
         }
      },
      @{
         Name = "LoginType"
         Expression = {
            $xml = [xml]$_.ToXml()
            $lt = $xml.Event.EventData.Data |
               Where-Object { $_.Name -eq 'LogonType' } |
               Select-Object -ExpandProperty '#text'
            $LoginTypes[[int]$lt]
         }
      },
      @{
         Name = "SourceIP"
         Expression = {
            $xml = [xml]$_.ToXml()
            $ip = $xml.Event.EventData.Data |
               Where-Object { $_.Name -eq 'IpAddress' } |
               Select-Object -ExpandProperty '#text'
            if ($ip -eq "::1") { "127.0.0.1" } else { $ip }
         }
      }

Write-Host "# Logins: $($Logins.Count)"
$Logins
```
## Event ID 4688 and Command Line Auditing
Ah, event 4688. What a wonderful thing.
```
$events = Get-WinEvent -MaxEvents 100 -FilterHashtable `
   @{LogName="Security"; Id=4688}

foreach ($event in $events) {
    $xml  = [xml]$event.ToXml()
    $time = $event.TimeCreated
    $cmd  = ($xml.Event.EventData.Data |
                Where-Object { $_.Name -eq "CommandLine" } |
                Select-Object -ExpandProperty '#text' `
                   -ErrorAction SilentlyContinue)

    # Default to blank or a placeholder if missing
    if (-not $cmd) { $cmd = "<no command line>" }

    "$time | $cmd"
}
```
## Sysmon 
Love this tool. Thanks, Mark R!
```
param(
   [string]$LogName =
      'Microsoft-Windows-Sysmon/Operational'
)

# Collect User + CommandLine pairs from last 24 hours
$pairs = Get-WinEvent -FilterHashtable @{
   LogName   = $LogName
   Id        = 1
   StartTime = (Get-Date).AddDays(-1)
} |
   ForEach-Object {
      $xml     = [xml]$_.ToXml()
      $user    = $null
      $cmd     = $null
      $procId  = $null
      $parentId = $null

      foreach ($d in $xml.Event.EventData.Data) {
         if ($d.Name -eq 'User' -or
             $d.Name -eq 'UserID' -or
             $d.Name -eq 'UserName') {
            $user = $d.'#text'
         }
         if ($d.Name -eq 'CommandLine' -or
             $d.Name -eq 'Command') {
            $cmd = $d.'#text'
         }
         if ($d.Name -eq 'ProcessId') {
            $procId = $d.'#text'
         }
         if ($d.Name -eq 'ParentProcessId') {
            $parentId = $d.'#text'
         }
      }

      if ($user -match '\$$') {
         $user = "MACHINE:$user"
      }

      if ($cmd) {
         [PSCustomObject]@{
            User        = $user
            CommandLine = $cmd
            ProcessId   = $procId
            ParentPid   = $parentId
         }
      }
   }

# Count and display per user, sorted by count
$pairs |
   Group-Object -Property User,CommandLine |
   ForEach-Object {
      $parts = $_.Name.Split(',')
      [PSCustomObject]@{
         User        = $parts[0].Trim()
         CommandLine = $parts[1].Trim()
         Count       = $_.Count
      }
   } |
   Sort-Object User,
      @{ Expression = 'Count'; Descending = $true } |
   Group-Object -Property User |
   ForEach-Object {
      Write-Output "User: $($_.Name)"
      $_.Group |
         Sort-Object -Property Count -Descending |
         ForEach-Object {
            "{0,5}  {1}" -f $_.Count, $_.CommandLine
         }
   }
```
How about a spreadsheet like output of process events from sysmon?
```
param(
   [string]$LogName =
      'Microsoft-Windows-Sysmon/Operational'
)

function Wrap-Text {
   param(
      [string]$Text,
      [int]$Width = 80
   )
   $pos = 0
   while ($pos -lt $Text.Length) {
      $len = [Math]::Min($Width,
         $Text.Length - $pos)
      $Text.Substring($pos,$len)
      $pos += $len
   }
}

# Collect process fields from last 24 hours
$events = Get-WinEvent -FilterHashtable @{
   LogName   = $LogName
   Id        = 1
   StartTime = (Get-Date).AddDays(-1)
} |
   ForEach-Object {
      $xml  = [xml]$_.ToXml()
      $user = $null
      $img  = $null
      $cmd  = $null
      $proc = $null
      $ppid = $null

      foreach ($d in $xml.Event.EventData.Data) {
         if ($d.Name -eq 'User' -or
             $d.Name -eq 'UserID' -or
             $d.Name -eq 'UserName') {
            $user = $d.'#text'
         }
         if ($d.Name -eq 'Image') {
            $img = $d.'#text'
         }
         if ($d.Name -eq 'CommandLine' -or
             $d.Name -eq 'Command') {
            $cmd = $d.'#text'
         }
         if ($d.Name -eq 'ProcessId') {
            $proc = $d.'#text'
         }
         if ($d.Name -eq 'ParentProcessId') {
            $ppid = $d.'#text'
         }
      }

      if ($user -match '\$$') {
         $user = "MACHINE:$user"
      }

      if ($cmd) {
         [PSCustomObject]@{
            User        = $user
            Image       = $img
            CommandLine = $cmd
            ProcessId   = $proc
            ParentPid   = $ppid
         }
      }
   }

# Long-tail by CommandLine, but show full row fields
$summary = $events |
   Group-Object -Property CommandLine |
   ForEach-Object {
      $cmd  = $_.Name
      $any  = $_.Group | Select-Object -First 1
      [PSCustomObject]@{
         Count       = $_.Count
         User        = $any.User
         Image       = $any.Image
         ProcessId   = $any.ProcessId
         ParentPid   = $any.ParentPid
         CommandLine = $cmd
      }
   } |
   Sort-Object -Property Count -Descending

foreach ($row in $summary) {
   $head = '{0,5} {1} {2} {3} {4} ' -f
      $row.Count,
      $row.Image,
      $row.ProcessId,
      $row.ParentPid,
      $row.User

   $chunks = Wrap-Text -Text $row.CommandLine `
      -Width 80

   $first = $true
   foreach ($c in $chunks) {
      if ($first) {
         Write-Output ($head + $c)
         $first = $false
      } else {
         Write-Output (' ' * $head.Length + $c)
      }
   }
}
```
How about a pipe delimited output eh?
```
$events = Get-WinEvent -FilterHashtable @{
   LogName = "Microsoft-Windows-Sysmon/Operational"
   Id      = 1
}

foreach ($event in $events) {

   $xml  = [xml]$event.ToXml()
   $data = $xml.Event.EventData.Data

   $createdTime = $event.TimeCreated.DateTime
   $parentProcId = ($data |
      Where-Object { $_.Name -eq 'ParentProcessId' }).'#text'
   $parentImage = ($data |
      Where-Object { $_.Name -eq 'ParentImage' }).'#text'
   $parentCmdLine = ($data |
      Where-Object { $_.Name -eq 'ParentCommandLine' }).'#text'
   $processId = ($data |
      Where-Object { $_.Name -eq 'ProcessId' }).'#text'
   $processImage = ($data |
      Where-Object { $_.Name -eq 'Image' }).'#text'
   $description = ($data |
      Where-Object { $_.Name -eq 'Description' }).'#text'
   $commandLine = ($data |
      Where-Object { $_.Name -eq 'CommandLine' }).'#text'
   $user = ($data |
      Where-Object { $_.Name -eq 'User' }).'#text'

   if ($user -match '\$$') {
      $user = "MACHINE:$user"
   }

   $fields = @(
      $createdTime
      $parentProcId
      $parentImage
      $parentCmdLine
      $processId
      $processImage
      $description
      $commandLine
      $user
   )

   $line = $fields -join '|'
   $line
}
```