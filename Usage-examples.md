## Check multiple IP addresses

Resolve hostname to IP addresses and check them:

```
checkip $(dig +short eset.sk)
```

## Read from stdin

To find out who interacts with your system parse IP addresses from logs and check them:

```
sudo journalctl --since today | \
perl -wlne '/((?:\d{1,3}\.){3}\d{1,3})/ && print $1' | sort | uniq | \
checkip
```

## Use JSON output

Find suspicious IP addresses:

```
cat /tmp/ips.txt | \
checkip -j 2> /dev/null | \
jq -r 'select(.malicious_prob > 0.15) | .ipaddr'
```

Find Russian IP addresses:

```
cat /tmp/ips.txt | \
checkip -j 2> /dev/null | \
jq -r '.ipaddr as $ip | .checks[] | select (.name == "db-ip.com" and .info.iso_code == "RU") | $ip'
```

Find suspicious Russian IP addresses:

```
cat /tmp/ips.txt | \
checkip -j 2> /dev/null | \
jq -r '.ipaddr as $ip | .malicious_prob as $prob | .checks[] | select (.name == "db-ip.com" and .info.iso_code == "RU" and $prob > 0.15) | $ip'
```

## Check random IP addresses

```
./randip 10 | checkip # 10 IP addresses
```