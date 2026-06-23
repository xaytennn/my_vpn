# my_vpn
Create simple handmade vpn

Start program:
1. Always run with sudo, because we use RAW-socket and tun
2. We need write route for our tun:  $ sudo ip route add 8.8.8.8/32 dev tun0 
3. For tests use dns-request: $ dig @8.8.8.8 google.com -b 10.0.0.1