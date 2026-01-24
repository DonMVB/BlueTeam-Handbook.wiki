# Chapter Eight: Linux Volatile Data System Investigation

## Process Details
```
lsmod				# Get currently loaded modules and their size
cat /proc/modules		# Get loaded modules with more detail
modinfo MODULE_NAME		# Investigate specifics of a named module (from lsmod)
```
```
# Check loaded kernel modules to see if they are signed
for mod in $(lsmod | awk 'NR>1 {print $1}'); do
  echo -n "$mod: "
  modinfo "$mod" 2>/dev/null \
    | grep -q "sig_id" && echo "SIGNED" \
    || echo "UNSIGNED"
Done
```
```
# From the output of lsmod (modules in use), 
# get the parameters for each module

lsmod | awk 'NR>1 {print $1}' | while read module; do
  echo "=== Module: $module ==="
  if [ -d "/sys/module/$module/parameters/" ]; then
    ls "/sys/module/$module/parameters/" 2>/dev/null \
      | while read param; do
          echo -n "$param: "
          cat "/sys/module/$module/parameters/$param" \
            2>/dev/null || echo "[unreadable]"
        done
    echo
  else
    echo "No parameters directory found"
    echo
  fi
done
```

## lsof (all hail lsof!)
There are numerous useful lsof commands. This is a must have IR tool. To get full benefit, run these with sudo or as root. 
```
lsof -i TCP:22
lsof +D /DIRECTORY_NAME	# Open files in DIRECTORY_NAME
lsof -c PROCESS_NAME	# Files opened by a PROCESS_NAME (lsof -c vi)
lsof -u USER			# Objects opened by a user
# To see unique files, which will also show you files opened by the window manager, the shell, etc.
lsof -u USER | awk 'NR>1 && $9!="" {print $9}' | sort -u

# To see files opened by a process, and filter out /usr/lib
lsof -p PROCESS_ID# | grep -v "/usr/lib"
# Internet Connections, IP addresses and port numbers instead of names
lsof -i -n -P
# Or a more compressed output
lsof -i -n -P | awk 'NR==1 || /TCP|UDP/ {print $1, $3, $8, $9}'
lsof -i tcp -n -P 		# TCP only 
lsof -i udp -n -P 		# UDP only 
# Get the command, process name, user name, 
lsof -i -n -P -c /.*/ | grep -E "(LISTEN|\*:\*)" | awk '{print $1, $3, $8, $9}' | sort -u
# Or the command, user, address, and path by getting the process ID from 
# lsof, and looking for the exe name in the /proc pseudo file system
# See established connections for the user themselves (as the user, you only see activity for their UID)
lsof -i TCP:1-65535
# Run as root and see what on the system is listening on UDP
sudo lsof -i UDP:1-65536

```
```
# To see unique directory paths where there are files opened by a user:
lsof -u USER | grep -i DIR | awk '{print $9}' | sort -u

#!/bin/bash
# Filter out common directories
echo "User check"
lsof -u "$USER" \
  | grep -v -E '/(proc|sys|dev)' \
  | awk 'NR>1 && $9!="" {print $9}' \
  | sort -u \
  | awk 'NR>1 && $9!="" {print $9}' \
  | grep -v '^\[.*\]$' \
  | sort -u
```
```
# Now filter out pseudo files like [heap], [stack], [vdso], etc.
echo "user two check"
lsof -u "$USER" \
  | grep -v -E '/(proc|sys|dev|usr|var)' \
  | awk 'NR>1 && $9!="" {print $9}' \
  | grep -v '^\[.*\]$' \
  | sort -u
```
This is a particularly powerful command. It gets the command, user, address, and path by getting the process ID from 
lsof, and looking for the exe name in the /proc pseudo file system. 

```
lsof -i -n -P \
  | grep -E "LISTEN|UDP.*\*:" \
  | while read line; do
      pid=$(echo "$line" | awk '{print $2}')
      cmd=$(echo "$line" | awk '{print $1}')
      user=$(echo "$line" | awk '{print $3}')
      addr=$(echo "$line" | awk '{print $8 $9}')

      path=$(
        readlink -f "/proc/$pid/exe" 2>/dev/null \
          || echo "[UNKNOWN]"
      )

      echo "$cmd $user $addr $path"
    done \
  | sort -u
```
## Package Checks

```
#!/bin/bash
cutoff=$(date -d '90 days ago' '+%Y-%m-%d')
grep "install " /var/log/dpkg.log* \
  | grep "$cutoff" \
  || find /var/log -name "dpkg.log*" \
       -exec zgrep "install " {} \; \
  | awk -v cutoff="$cutoff" '$1 >= cutoff'
```

```
cutoff=$(date -d '90 days ago' '+%Y-%m-%d')

{
  zcat /var/log/apt/history.log*.gz 2>/dev/null
  cat  /var/log/apt/history.log      2>/dev/null
} \
| awk -v cutoff="$cutoff" '
    /^Start-Date: / {
      date = $2
      if (date >= cutoff) {
        record = 1
        print "=== " $0 " ==="
      } else {
        record = 0
      }
    }

    record && /^(Commandline|Install|Upgrade): / {
      print $0
    }

    /^End-Date: / && record {
      print $0
      print ""
    }
  '
```

## Containment with iptables
```
#!/bin/bash

PATH=/sbin
export PATH

# Flush previous rules
iptables -F

# Default deny
iptables -P INPUT DROP
iptables -P OUTPUT DROP
iptables -P FORWARD DROP

# Loopback rules
iptables -A INPUT  -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A INPUT  -s 127.0.0.0/8 -j DROP

# SSH from 10.110.0.0/16
iptables -A INPUT -s 10.110.0.0/16 \
  -p tcp --dport 22 -m state --state NEW -j ACCEPT

# SSH from specific IPs
iptables -A INPUT -s 192.168.44.36 \
  -p tcp --dport 22 -m state --state NEW -j ACCEPT

iptables -A INPUT -s 192.168.44.37 \
  -p tcp --dport 22 -m state --state NEW -j ACCEPT

# Established inbound traffic
iptables -A INPUT -p tcp \
  -m state --state ESTABLISHED,RELATED -j ACCEPT

iptables -A INPUT -p udp \
  -m state --state ESTABLISHED,RELATED -j ACCEPT

iptables -A INPUT -p icmp \
  -m state --state ESTABLISHED,RELATED -j ACCEPT

# Allow all outbound traffic
iptables -A OUTPUT -p tcp \
  -m state --state NEW,ESTABLISHED -j ACCEPT

iptables -A OUTPUT -p udp \
  -m state --state NEW,ESTABLISHED -j ACCEPT

iptables -A OUTPUT -p icmp \
  -m state --state NEW,ESTABLISHED -j ACCEPT

# Log remaining traffic
iptables -A INPUT   -j LOG
iptables -A OUTPUT  -j LOG
iptables -A FORWARD -j LOG
```
IPTables also has a NAT chain. Here are a variety of commands to review its content.
```
# Show all NAT table rules with line numbers
iptables -t nat -L -n --line-numbers
# Show NAT table rules with packet/byte counters
iptables -t nat -L -n -v
# Show NAT table rules with both line numbers and counters
iptables -t nat -L -n -v --line-numbers
# Show just the PREROUTING chain in NAT table
iptables -t nat -L PREROUTING -n -v
# Show just the POSTROUTING chain in NAT table
iptables -t nat -L POSTROUTING -n -v
# Show just the OUTPUT chain in NAT table
iptables -t nat -L OUTPUT -n -v
```