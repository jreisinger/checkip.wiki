Generate 10 random IP addresses and check them:

```
./randip 10 | checkip -a                    # all available checks
./randip 10 | checkip -a -c 10              # faster
./randip 10 | checkip -a -c 10 2> /dev/null # ignore errors
```

Find out who interacts with your Linux system:

```
sudo journalctl --since today | \
perl -wlne '/((?:\d{1,3}\.){3}\d{1,3})/ && print $1' | sort | uniq | \
checkip 2> /dev/null
```

Find suspicious Russian IP addresses:

```
./randip 100 | \
checkip -j 2> /dev/null | \
jq -r '.ipaddr as $ip | .malicious_prob as $prob | .checks[] | select (.name == "db-ip.com" and .info.iso_code == "RU" and $prob > 0.15) | $ip'
```

Interesting IP addresses:

```
37.155.130.44   # Batman :-), according to maxmind.com
210.236.71.16   # bad TLS cert, many open ports
195.133.143.96  # expired TLS cert
40.115.187.98   # 50% malicious, M$
92.118.161.1    # 60% malicious
192.241.221.130 # 70% malicious
```
