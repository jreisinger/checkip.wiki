Check multiple IP addresses coming from stdin:

```
dig +short eset.sk | checkip
```

Select only Sec (1) and InfoSec (2) check [type](https://pkg.go.dev/github.com/jreisinger/checkip#Type) and show which [check](https://pkg.go.dev/github.com/jreisinger/checkip/check) considers the IP address to be malicious:

```
checkip -j 91.228.166.47 | \
jq -r '.checks[] | select(.type==1 or .type==2) | "\(.malicious) \(.name)"'
```

Generate random IP addresses and see if they are considered malicious by any of the available checks:

```
./randip 30 | checkip -a -c 10 -j 2> /dev/null | \
jq -r '"\(.malicious_prob) \(.ipaddr)"'
```

Generate random IP addresses and see which are Russians or Chinese:

```
./randip 30 | checkip -c 10 -j 2> /dev/null | \
jq -r '.ipaddr as $ip | .checks[] | select (.name == "db-ip.com" and (.info.iso_code == "RU" or .info.iso_code == "CN")) | $ip'
```

Find out who interacts with your Linux system:

```
sudo journalctl --since today | \
perl -wlne '/((?:\d{1,3}\.){3}\d{1,3})/ && print $1' | sort | uniq > /tmp/ips.txt

cat /tmp/ips.txt | checkip 2> /dev/null
```