# Chapter Six: Windows Host Analysis with PowerShell 

## Enable WinRM on a stand alone system
This is a non trivial process. In the example, the IP is used. This technique should only be used when there is no option - such as enabling WinRM in the domain. Note that this will not work when an adapter is Public. WinRM refuses to create an HTTPS listener or open the firewall rule if any active network adapter is marked Public. 
```
try {
    Enable-PSRemoting -Force
    Write-Host "WinRM is now enabled."

    $hn  = "IP-or-HOSTNAME-HERE"
    $cs  = "Cert:\LocalMachine\My"
    $cert = New-SelfSignedCertificate `
              -DnsName $hn -CertStoreLocation $cs

    $tp = $cert.Thumbprint
    Write-Host "Self-signed certificate created. Thumbprint: $tp"

    $A = "@{Hostname='$hn'; CertificateThumbprint='$tp'}"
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