## Check multiple IP addresses

```
checkip $(dig +short eset.sk)
```

Output:

```
--- 91.228.167.128 ---
cert        TLS 1.3, 2023/01/02, www.eset.com, eset.com
db-ip.com   Petržalka, Slovakia
dns name    h3-webredir02-v.eset.com
iptoasn.com ESET-AS
ping        0% packet loss, sent 5, recv 5, avg round-trip 14 ms
malicious   0% (0/6) ✅
--- 91.228.166.47 ---
cert        TLS 1.3, 2023/01/02, www.eset.com, eset.com
db-ip.com   Petržalka, Slovakia
dns name    skh1-webredir01-v.eset.com
iptoasn.com ESET-AS
ping        0% packet loss, sent 5, recv 5, avg round-trip 19 ms
malicious   0% (0/6) ✅
```

## Read from standard input (stdin)

To find out who is interacting with your system parse IP addresses from logs and check them:

```
$ sudo journalctl --since today | \
perl -wlne '/((?:\d{1,3}\.){3}\d{1,3})/ && print $1' | sort | uniq | \
checkip
```

Sample output:

```
--- 165.231.133.62 ---
db-ip.com   Stockholm, Sweden
iptoasn.com PACKETEXCHANGE
ping        0% packet loss, sent 5, recv 5, avg round-trip 35 ms
malicious   17% (1/6) 🤏
checkip: Tls: dial tcp 142.4.5.35:443: i/o timeout
--- 142.4.5.35 ---
db-ip.com   Provo (East Bay), United States
dns name    142-4-5-35.unifiedlayer.com
iptoasn.com UNIFIEDLAYER-AS-1
ping        0% packet loss, sent 5, recv 5, avg round-trip 161 ms
malicious   67% (4/6) 🚫
checkip: Tls: dial tcp 156.207.253.67:443: i/o timeout
--- 156.207.253.67 ---
db-ip.com   Giza, Egypt
dns name    host-156.207.67.253-static.tedata.net
iptoasn.com TE-AS TE-AS
ping        100% packet loss, sent 5, recv 0, avg round-trip 0 ms
malicious   0% (0/6) ✅
```

## Use JSON output

Find malicious IP addresses

```
threshold=2 # number of checks that need to think the IP address is malicious
for ip in $(cat /tmp/ips.txt); do 
    n=$(checkip -j $ip | jq '.checks[] | select((.type==1 or .type==2) and .malicious==true) | .name' | wc -l)
    [[ $n -gt $threshold ]] && echo $ip
done
```