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