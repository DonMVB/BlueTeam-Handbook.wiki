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