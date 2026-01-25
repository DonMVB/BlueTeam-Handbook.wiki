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