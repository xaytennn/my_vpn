# my_vpn
Create simple handmade vpn (current status: simple nat)

Start program:
1. Always run with sudo, because we use RAW-socket and tun
2. We need write route for our tun:  $ sudo ip route add 8.8.8.8/32 dev tun0 
3. For tests use dns-request: $dig @192.168.100.1 google.com -b 192.168.100.2 +timeout=5

Testing: 
1. Use ./test_nat.sh for check ICMP, UDP, DNS request