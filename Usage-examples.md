## Check multiple IP addresses

Resolve hostname to IP addresses and check them:

```
checkip $(dig +short eset.sk)
```

Generate 10 random IP addresses and check them with all we have:

```
./randip 10 | checkip -a
./randip 10 | checkip -a -c 10              # faster
./randip 10 | checkip -a -c 10 2> /dev/null # ignore errors
```

## Read from stdin

To find out who interacts with your system parse IP addresses from logs and check them:

```
sudo journalctl --since today | \
perl -wlne '/((?:\d{1,3}\.){3}\d{1,3})/ && print $1' | sort | uniq | \
checkip
```

## Use JSON output

Generate 100 random IP addresses (or get them from logs, for example):

```
./randip 100 > /tmp/ips.txt
```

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

## Interesting checkip results

Batman :-)

```
> checkip -a 37.155.130.44
abuseipdb.com   domain: turktelekom.com.tr, usage type: n/a
db-ip.com       Gaziantep, Turkey
dns mx          turktelekom.com.tr: mx01.turktelekom.com.tr, mx03.turktelekom.com.tr
iptoasn.com     TT_MOBIL Istanbul
maxmind.com     Batman, Turkey
ping            100% packet loss (5/0), avg round-trip 0 ms
virustotal.com  network: 37.154.0.0/15, SAN: n/a
malicious       0% (0/10) ✅
```
