from scapy.all import *
send(IP(dst="127.0.0.1")/ICMP(), count=5)
