## Find out from your server logs who is interacting with your system

Parse IP addresses from logs:
```
sudo journalctl --since today | \
perl -wlne '/((?:\d{1,3}\.){3}\d{1,3})/ && print $1' | sort | uniq > /tmp/ips.txt
```

Check the parsed IP addresses:
```
for ip in $(cat /tmp/ips.txt); do echo --- $ip ---; checkip $ip 2> /dev/null; done
```

Sample output:
```
--- 156.207.253.67 ---
db-ip.com   Giza, Egypt
dns name    host-156.207.67.253-static.tedata.net
iptoasn.com TE-AS TE-AS
ping        100% packet loss, sent 5, recv 0, avg round-trip 0 ms
malicious   0% (0/6) ✅
--- 165.231.133.62 ---
db-ip.com   Stockholm, Sweden
iptoasn.com PACKETEXCHANGE
ping        0% packet loss, sent 5, recv 5, avg round-trip 30 ms
malicious   17% (1/6) 🤏
--- 142.4.5.35 ---
db-ip.com   Provo (East Bay), United States
dns name    142-4-5-35.unifiedlayer.com
iptoasn.com UNIFIEDLAYER-AS-1
ping        0% packet loss, sent 5, recv 5, avg round-trip 155 ms
tls         TLS 1.3, bestlifenlp.com, mail.bestlifenlp.com, www.bestlifenlp.com
malicious   67% (4/6) 🚫
```

## Find malicious IP addresses

```
threshold=2 # number of checks that need to think the IP address is malicious
for ip in $(cat /tmp/ips.txt); do 
    n=$(checkip -j $ip 2> /dev/null | jq '.checks[] | select((.type==1 or .type==2) and .malicious==true) | .name' | wc -l)
    [[ $n -gt $threshold ]] && echo $ip
done
```