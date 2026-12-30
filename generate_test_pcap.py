#!/usr/bin/env python3
"""Generate a test .pcap file for traffic_analyzer.py testing."""

import dpkt
from scapy.all import *

# Configuration
HOST_A_IP = "192.168.1.10"
HOST_B_IP = "192.168.1.20"
MAC_A_PORT1 = "00:11:22:33:44:55"  # Host A MAC at switchport 1
MAC_A_PORT2 = "CC:DD:EE:FF:00:11"  # Host A MAC at switchport 2  
MAC_B_PORT1 = "66:77:88:99:AA:BB"  # Host B MAC at switchport 1
MAC_B_PORT2 = "22:33:44:55:66:77"  # Host B MAC at switchport 2

packets = []
base_time = 1703980800.0  # Start timestamp (Dec 31, 2023)

# Generate traffic for both directions across both port pairs
for direction in ['A->B', 'B->A']:
    for i in range(50):
        if direction == 'A->B':
            src_mac = MAC_A_PORT1 if (i % 2 == 0) else MAC_A_PORT2
            dst_mac = MAC_B_PORT1 if (i % 2 == 0) else MAC_B_PORT2
            
            pkt = Ether(src=src_mac, dst=dst_mac) / \
                 IP(src=HOST_A_IP, dst=HOST_B_IP, id=i*10+1) / \
                 TCP(sport=5000+i, dport=80, flags="SA")
        else:  # B->A
            src_mac = MAC_B_PORT1 if (i % 2 == 0) else MAC_B_PORT2
            dst_mac = MAC_A_PORT1 if (i % 2 == 0) else MAC_A_PORT2
            
            pkt = Ether(src=src_mac, dst=dst_mac) / \
                 IP(src=HOST_B_IP, dst=HOST_A_IP, id=i*10+2) / \
                 TCP(sport=80, dport=5000+i, flags="A")
        
        # Add small delay between packets (simulating real traffic timing)
        pkt.time = base_time + i * 0.01
        packets.append(pkt)

# Write to pcap file
wrpcap("test_bidirectional_traffic.pcap", packets)
print(f"Generated test_bidirectional_traffic.pcap with {len(packets)} packets")
print(f"Traffic between: {HOST_A_IP} and {HOST_B_IP}")
print(f"MAC addresses configured for 2 switchports per host")
