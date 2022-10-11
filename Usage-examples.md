Check multiple IP addresses coming from STDIN:

```
dig +short eset.sk | checkip
```

Continuously generate random IP addresses and check them (hit Ctrl-C to stop):

```
while true; do ./randip; sleep 2; done | checkip 2> /dev/null
```

Select only Sec (1) and InfoSec (2) check [type](https://pkg.go.dev/github.com/jreisinger/checkip#Type) and output JSON showing which [check](https://pkg.go.dev/github.com/jreisinger/checkip/check) considers the IP address to be malicious:

```
checkip -j 91.228.166.47 | \
jq -r '.checks[] | select(.type > 0) | "\(.malicious) \(.name)"'
```

Select only Sec (1) and InfoSec (2) check type and checks that consider the IP address malicious:

```
checkip -j 34.250.182.30 | \
jq '.checks[] | select(.type > 0 and .malicious == true)'
```

Generate random IP addresses and see their probability of being malicious:

```
./randip 30 | checkip -a -c 10 -j 2> /dev/null | \
jq -r '"\(.malicious_prob) \(.ipaddr)"'
```

Generate random IP addresses and select Russians or Chinese:

```
./randip 100 | checkip -c 20 -j 2> /dev/null | \
jq -r '.ipaddr as $ip | .checks[] | select (.name == "db-ip.com" and (.info.iso_code == "RU" or .info.iso_code == "CN")) | $ip'
```

Find out who interacts with your Linux system:

```
sudo journalctl --since today | \
perl -wlne '/((?:\d{1,3}\.){3}\d{1,3})/ && print $1' | \
checkip 2> /dev/null
```

```
sudo journalctl --since today | \
perl -wlne '/((?:\d{1,3}\.){3}\d{1,3})/ && print $1' | sort | uniq > /tmp/ips.txt

cat /tmp/ips.txt | checkip 2> /dev/null
```