## Check multiple IP addresses

```
checkip $(dig +short eset.sk)
```

## Read from stdin

To find out who is interacting with your system parse IP addresses from logs and check them:

```
sudo journalctl --since today | \
perl -wlne '/((?:\d{1,3}\.){3}\d{1,3})/ && print $1' | sort | uniq | \
checkip
```

## Use JSON output

Find suspicious Russian IP addresses:

```
head /tmp/ips.txt | \
checkip -j | \
jq -r 'select(.malicious_prob > 0.15) | .ipaddr'
```