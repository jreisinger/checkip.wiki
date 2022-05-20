Check multiple IP addresses coming from stdin:

```
$ dig +short eset.sk | checkip
--- 91.228.167.128 ---
db-ip.com       Petržalka, Slovakia
dns name        h3-webredir02-v.eset.com
iptoasn.com     ESET-AS
ping            0% packet loss (5/5), avg round-trip 42 ms
shodan.io       OS: n/a, open: tcp/80 (nginx), tcp/443 (nginx), vulns: n/a
tls             TLS 1.3, exp. 2023/01/02, www.eset.com, eset.com
malicious       0% (0/8) ✅
--- 91.228.166.47 ---
db-ip.com       Petržalka, Slovakia
dns name        skh1-webredir01-v.eset.com
iptoasn.com     ESET-AS
ping            0% packet loss (5/5), avg round-trip 11 ms
shodan.io       OS: n/a, open: tcp/80 (nginx), tcp/443 (nginx), vulns: n/a
tls             TLS 1.3, exp. 2023/01/02, www.eset.com, eset.com
malicious       0% (0/8) ✅
```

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
