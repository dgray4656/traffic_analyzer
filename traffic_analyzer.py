#!/usr/bin/env python3
"""Pure Python traffic analyzer - no scapy dependency."""

import argparse
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional, Tuple, List
from os import getenv as get_env

import dpkt
import struct
import socket



@dataclass
class Packet:
    """Represents a single packet with metadata."""
    timestamp: float
    src_mac: str
    dst_mac: str
    src_ip: str
    dst_ip: str
    ip_id: int
    protocol: str
    layer3_len: int
    packet_num: int  # Original packet number in capture file (0-indexed)
    src_port: int = 0          # TCP/UDP source port (0 if not applicable)
    dst_port: int = 0          # TCP/UDP destination port (0 if not applicable)
    layer4_len: int = 0        # L4 payload length (TCP/UDP data size)
    layer4_info: Optional[str] = None



@dataclass
class FlowStats:
    """Statistics for a unidirectional flow."""
    packets_at_source_port: int = 0   # Packets captured at source switchport (e.g., Port 1 for A->B)
    packets_at_dest_port: int = 0     # Packets captured at destination switchport (e.g., Port 2 for A->B)
    bytes_at_source_port: int = 0     # Bytes captured at source port for bandwidth calc
    first_seen: float = field(default_factory=lambda: float('inf'))
    last_seen: float = field(default_factory=lambda: float('-inf'))
    latencies: List[float] = field(default_factory=list)

    @property
    def packets_sent(self) -> int:
        """Backward compatibility - returns packets at source port."""
        return self.packets_at_source_port
    
    @property
    def packets_received(self) -> int:
        """Returns packets at destination port."""
        return self.packets_at_dest_port

    @property
    def duration(self) -> float:
        return self.last_seen - self.first_seen if self.packets_at_source_port > 1 else 0

    @property
    def loss_rate(self) -> float:
        """Calculate packet loss rate as percentage (0-100)."""
        total = self.packets_at_source_port  # Use source count as denominator
        lost = abs(self.packets_at_source_port - self.packets_at_dest_port)
        return (lost / total * 100) if total > 0 else 0.0

    @property
    def avg_latency_ms(self) -> float:
        """Calculate average one-way latency in milliseconds."""
        if not self.latencies:
            return 0.0
        return sum(self.latencies) / len(self.latencies)

    @property
    def min_latency_ms(self) -> float:
        return min(self.latencies) if self.latencies else 0.0

    @property
    def max_latency_ms(self) -> float:
        return max(self.latencies) if self.latencies else 0.0



class PcapTrafficAnalyzer:
    """Analyzes pcap files for bidirectional traffic metrics using dpkt."""

    def __init__(self, config_path: str = ".env"):
        import os
        from dotenv import load_dotenv
        load_dotenv(config_path)

        # Configuration from .env file
        self.host_a_ip = self._get_env("HOST_A_IP")
        self.host_b_ip = self._get_env("HOST_B_IP")
        
        # Normalize MAC addresses by removing colons for comparison with pcap output
        raw_mac_a_port1 = self._get_env("MAC_A_PORT1")
        raw_mac_a_port2 = self._get_env("MAC_A_PORT2")
        raw_mac_b_port1 = self._get_env("MAC_B_PORT1")
        raw_mac_b_port2 = self._get_env("MAC_B_PORT2")
        
        self.mac_a_port1 = raw_mac_a_port1.upper().replace(":", "")
        self.mac_a_port2 = raw_mac_a_port2.upper().replace(":", "")
        self.mac_b_port1 = raw_mac_b_port1.upper().replace(":", "")
        self.mac_b_port2 = raw_mac_b_port2.upper().replace(":", "")

        # Validate configuration
        self._validate_config()

        # Storage for packets and statistics
        self.packets: dict[str, List[Packet]] = defaultdict(list)
        self.stats: dict[str, FlowStats] = {}

    def _get_env(self, key: str) -> str:
        """Get environment variable with error handling."""
        value = get_env(key)
        if not value:
            raise ValueError(f"Missing required environment variable: {key}")
        return value

    def _validate_config(self):
        """Validate that all required configuration is present."""
        missing = []

        ip_vars = ["HOST_A_IP", "HOST_B_IP"]
        mac_vars = [
            "MAC_A_PORT1", "MAC_A_PORT2",
            "MAC_B_PORT1", "MAC_B_PORT2"
        ]

        for var in ip_vars:
            if not self._get_env(var):
                missing.append(var)

        for var in mac_vars:
            value = get_env(var, "").upper().replace(":", "")
            # Basic MAC address format validation (XX:XX:XX:XX:XX:XX or XXXXXXXXXX)
            if not value or len(value) != 12:
                missing.append(var)

        if missing:
            raise ValueError(f"Missing or invalid configuration variables: {', '.join(missing)}")

    def load_pcap(self, pcap_path: str):
        """Load and parse the pcap file using dpkt."""
        path = Path(pcap_path)
        if not path.exists():
            raise FileNotFoundError(f"Pcap file not found: {pcap_path}")

        print(f"Loading packets from: {pcap_path}")

        try:
            # Try dpkt first (standard approach)
            self._load_pcap_with_dpkt(path)

            if not self.packets:
                # Fallback to raw parsing for Windows compatibility
                print("dpkt failed, trying raw binary parser...")
                self._load_pcap_raw(path)

        except Exception as e:
            import traceback
            print(f"Error during pcap parsing: {e}")
            print("Traceback:")
            traceback.print_exc()

    def _load_pcap_with_dpkt(self, path):
        """Load pcap using dpkt's standard reader."""
        with open(path, "rb") as f:
            pcap = dpkt.pcap.Reader(f)

            # First pass: collect all IPs and MACs for diagnostics (pre-load packets)
            packet_count = 0
            
            # Pre-read ALL packets into list to avoid EOF issue on second iteration (cross-platform)
            all_packets_list = []
            with open(path, "rb") as f2:
                magic = struct.unpack("<I", f2.read(4))[0]
                endian = ">" if magic == 0xa1b2c3d4 else ("<" if magic == 0xd4c3b2a1 else "")
                ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", f2.read(16))
                
                while True:
                    header = f2.read(16)
                    if len(header) < 16 or header == b"":
                        break
                    
                    ts_sec2, ts_usec2, incl_len2, orig_len2 = struct.unpack(endian + "IIII", header)
                    data = f2.read(incl_len2)
                    
                    if len(data) >= 14:  # Minimum Ethernet frame
                        all_packets_list.append((ts_sec + ts_usec / 1e6, data))
            all_ips = set()
            macs_found = set()

            for ts, buf in all_packets_list:
                eth = dpkt.ethernet.Ethernet(buf)

                if not isinstance(eth.data, dpkt.ip.IP):
                    continue
                
                ip = eth.data
                # Debug: Check IP field types - wrap with int() to handle any type
                try:
                    # Handle both bytes and integer formats from dpkt consistently
                    if isinstance(ip.src, bytes):
                        src_ip = socket.inet_ntoa(ip.src)
                    else:
                        src_ip = socket.inet_ntoa(struct.pack('!I', int(ip.src)))
                    
                    if isinstance(ip.dst, bytes):
                        dst_ip = socket.inet_ntoa(ip.dst)
                    else:
                        dst_ip = socket.inet_ntoa(struct.pack('!I', int(ip.dst)))
                except Exception as e2:
                    print(f"DEBUG: ip.src={ip.src!r} type={type(ip.src)}, error={e2}")
                    continue

                all_ips.add(src_ip)
                all_ips.add(dst_ip)

                macs_found.add(eth.src.hex().upper())
                macs_found.add(eth.dst.hex().upper())

                packet_count += 1

            print(f"Found {packet_count} total packets in pcap")
            if all_ips:
                print(f"Unique IPs found: {sorted(all_ips)}")
                print(f"Sample MACs found: {list(macs_found)[:5]}... (showing first 5)")

            # Check for our hosts
            if self.host_a_ip not in all_ips and self.host_b_ip not in all_ips:
                print(f"WARNING: Neither {self.host_a_ip} nor {self.host_b_ip} found in pcap!")
                return

            # Pre-load all packets to avoid EOF issue on second iteration (cross-platform)
            all_packets_list = []
            with open(path, "rb") as f:
                magic = struct.unpack("<I", f.read(4))[0]
                endian = ">" if magic == 0xa1b2c3d4 else ("<" if magic == 0xd4c3b2a1 else "")
                ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", f.read(16))
                
                while True:
                    header = f.read(16)
                    if len(header) < 16 or header == b"":
                        break
                    
                    ts_sec2, ts_usec2, incl_len2, orig_len2 = struct.unpack(endian + "IIII", header)
                    data = f.read(incl_len2)
                    
                    if len(data) >= 14:  # Minimum Ethernet frame
                        all_packets_list.append((ts_sec + ts_usec / 1e6, data))

            # Second pass - filter for our hosts only
            filtered_count = 0

            for ts, buf in all_packets_list:
                eth = dpkt.ethernet.Ethernet(buf)

                if not isinstance(eth.data, dpkt.ip.IP):
                    continue
                
                ip = eth.data
                # Debug: Check IP field types - wrap with int() to handle any type
                try:
                    # Handle both bytes and integer formats from dpkt consistently
                    if isinstance(ip.src, bytes):
                        src_ip = socket.inet_ntoa(ip.src)
                    else:
                        src_ip = socket.inet_ntoa(struct.pack('!I', int(ip.src)))
                    
                    if isinstance(ip.dst, bytes):
                        dst_ip = socket.inet_ntoa(ip.dst)
                    else:
                        dst_ip = socket.inet_ntoa(struct.pack('!I', int(ip.dst)))
                except Exception as e2:
                    print(f"DEBUG 2nd pass (load_pcap_with_dpkt): ip.src={ip.src!r} type={type(ip.src)}, error={e2}")
                    continue

                # Only process packets between our two hosts
                if not (src_ip == self.host_a_ip and dst_ip == self.host_b_ip) \
                   and not (src_ip == self.host_b_ip and dst_ip == self.host_a_ip):
                    continue

                layer4_len = 0
                if isinstance(ip.data, dpkt.tcp.TCP):
                    tcp = ip.data
                    payload_size = len(tcp.payload) if hasattr(tcp, 'payload') else "NO PAYLOAD"
                    layer4_len = payload_size if isinstance(payload_size, int) else 0
                elif isinstance(ip.data, dpkt.udp.UDP):
                    udp = ip.data
                    payload_size = len(udp.payload) if hasattr(udp, 'payload') else "NO PAYLOAD"  
                    layer4_len = payload_size if isinstance(payload_size, int) else 0

                parsed_packet = Packet(
                    timestamp=ts,
                    src_mac=eth.src.hex().upper(),
                    dst_mac=eth.dst.hex().upper(),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    ip_id=int(ip.id),
                    protocol="TCP" if isinstance(ip.data, dpkt.tcp.TCP) else ("UDP" if isinstance(ip.data, dpkt.udp.UDP) else "ICMP"),
                    layer3_len=len(buf),
                    packet_num=filtered_count + 1,
                    src_port=getattr(tcp, 'sport', 0) if isinstance(ip.data, dpkt.tcp.TCP) else (getattr(udp, 'sport', 0) if isinstance(ip.data, dpkt.udp.UDP) else 0),
                    dst_port=getattr(tcp, 'dport', 0) if isinstance(ip.data, dpkt.tcp.TCP) else (getattr(udp, 'dport', 0) if isinstance(ip.data, dpkt.udp.UDP) else 0),
                    layer4_len=len(buf),
                    layer4_info=f"TCP {tcp.sport}->{tcp.dport}" if isinstance(ip.data, dpkt.tcp.TCP) else f"UDP {udp.sport}->{udp.dport} if isinstance(ip.data, dpkt.udp.UDP) else ''",
                )

                # DEBUG: Print first few packets to verify size values are correct
                self.packets[src_ip].append(parsed_packet)
                filtered_count += 1
                
                if filtered_count <= 3:
                    frame_total = len(buf)
                    print(f"DEBUG packet #{filtered_count}: frame.total={frame_total} bytes, protocol={parsed_packet.protocol}")

            print(f"Parsed {filtered_count} packets total (matching configured hosts)")

    def _load_pcap_raw(self, path):
        """Raw binary pcap parser - Windows compatible."""
        # Read pcap global header (24 bytes)
        with open(path, "rb") as f:
            magic = struct.unpack("<I", f.read(4))[0]

            # Check endianness
            if magic == 0xa1b2c3d4:
                endian = ">"  # Big endian (network order)
            elif magic == 0xd4c3b2a1:
                endian = "<"  # Little endian
            else:
                print(f"Invalid pcap magic number: {hex(magic)}")
                return

            ts_sec, ts_usec, snaplen, netmask = struct.unpack(endian + "IIII", f.read(16))

            all_ips = set()
            macs_found = set()
            
            # First pass: count and collect info (packet_count for total packets)
            packet_count = 0
            while True:
                header = f.read(16)
                if len(header) < 16 or header == b"":
                    break

                ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", header)

                data = f.read(incl_len)
                if len(data) < 14:  # Minimum Ethernet frame
                    continue

                try:
                    eth = dpkt.ethernet.Ethernet(bytes(data))

                    if not isinstance(eth.data, dpkt.ip.IP):
                        continue
                    
                    ip = eth.data
                    # Debug: Check IP field types - wrap with int() to handle any type
                    try:
                        # Handle both bytes and integer formats from dpkt consistently
                        if isinstance(ip.src, bytes):
                            src_ip = socket.inet_ntoa(ip.src)
                        else:
                            src_ip = socket.inet_ntoa(struct.pack('!I', int(ip.src)))
                        
                        if isinstance(ip.dst, bytes):
                            dst_ip = socket.inet_ntoa(ip.dst)
                        else:
                            dst_ip = socket.inet_ntoa(struct.pack('!I', int(ip.dst)))
                    except Exception as e2:
                        print(f"DEBUG raw: ip.src={ip.src!r} type={type(ip.src)}, error={e2}")
                        continue

                    all_ips.add(src_ip)
                    all_ips.add(dst_ip)
                    macs_found.add(eth.src.hex().upper())
                    macs_found.add(eth.dst.hex().upper())

                    packet_count += 1
                    
                except Exception:
                    continue
            
            print(f"Found {packet_count} total packets in pcap")
            if all_ips:
                print(f"Unique IPs found: {sorted(all_ips)}")
                print(f"Sample MACs found: {list(macs_found)[:5]}... (showing first 5)")

            # Check for our hosts
            if self.host_a_ip not in all_ips and self.host_b_ip not in all_ips:
                print(f"WARNING: Neither {self.host_a_ip} nor {self.host_b_ip} found in pcap!")
                return

            # Second pass - filter for our hosts only (with renumbered packet_count)
            filtered_count = 0
            
            while True:
                header = f.read(16)
                if len(header) < 16 or header == b"":
                    break

                ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", header)

                data = f.read(incl_len)
                if len(data) < 14:
                    continue

                try:
                    eth = dpkt.ethernet.Ethernet(bytes(data))

                    if not isinstance(eth.data, dpkt.ip.IP):
                        continue
                    
                    ip = eth.data
                    # Debug: Check IP field types - wrap with int() to handle any type
                    try:
                        # Handle both bytes and integer formats from dpkt consistently
                        if isinstance(ip.src, bytes):
                            src_ip = socket.inet_ntoa(ip.src)
                        else:
                            src_ip = socket.inet_ntoa(struct.pack('!I', int(ip.src)))
                        
                        if isinstance(ip.dst, bytes):
                            dst_ip = socket.inet_ntoa(ip.dst)
                        else:
                            dst_ip = socket.inet_ntoa(struct.pack('!I', int(ip.dst)))
                    except Exception as e2:
                        print(f"DEBUG raw 2nd pass: ip.src={ip.src!r} type={type(ip.src)}, error={e2}")
                        continue

                    # Only process packets between our two hosts
                    if not (src_ip == self.host_a_ip and dst_ip == self.host_b_ip) \
                       and not (src_ip == self.host_b_ip and dst_ip == self.host_a_ip):
                        continue

                    src_mac = eth.src.hex().upper()
                    dst_mac = eth.dst.hex().upper()

                    # Calculate payload length before accessing tcp/udp variables
                    layer4_len = 0
                    if isinstance(ip.data, dpkt.tcp.TCP):
                        tcp = ip.data
                        layer4_len = 0
                        if isinstance(ip.data, dpkt.tcp.TCP):
                            tcp = ip.data
                            payload_size = len(tcp.payload) if hasattr(tcp, 'payload') else "NO PAYLOAD"
                            layer4_len = payload_size if isinstance(payload_size, int) else 0
                        elif isinstance(ip.data, dpkt.udp.UDP):
                            udp = ip.data
                            payload_size = len(udp.payload) if hasattr(udp, 'payload') else "NO PAYLOAD"  
                            layer4_len = payload_size if isinstance(payload_size, int) else 0
                        
                        parsed_packet = Packet(
                        timestamp=ts_sec + ts_usec / 1000000.0,
                        src_mac=src_mac,
                        dst_mac=dst_mac,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        ip_id=int(ip.id),
                        protocol="TCP" if isinstance(ip.data, dpkt.tcp.TCP) else ("UDP" if isinstance(ip.data, dpkt.udp.UDP) else "ICMP"),
                        layer3_len=len(data),
                        packet_num=filtered_count + 1,
                        src_port=getattr(tcp, 'sport', 0) if isinstance(ip.data, dpkt.tcp.TCP) else (getattr(udp, 'sport', 0) if isinstance(ip.data, dpkt.udp.UDP) else 0),
                        dst_port=getattr(tcp, 'dport', 0) if isinstance(ip.data, dpkt.tcp.TCP) else (getattr(udp, 'dport', 0) if isinstance(ip.data, dpkt.udp.UDP) else 0),
                        layer4_len=len(data),
                        layer4_info=f"TCP {tcp.sport}->{tcp.dport}" if isinstance(ip.data, dpkt.tcp.TCP) else f"UDP {udp.sport}->{udp.dport}",
                    )

                    # DEBUG: Print first few packets to verify size values are correct
                    self.packets[src_ip].append(parsed_packet)
                    filtered_count += 1
                    
                    if filtered_count <= 3:
                        frame_total = len(buf)
                        print(f"DEBUG packet #{filtered_count}: frame.total={frame_total} bytes, protocol={parsed_packet.protocol}")

                except Exception:
                    continue

            print(f"Parsed {filtered_count} packets total (matching configured hosts)")



    def _determine_capture_port(self, src_mac: str) -> int:
        """Determine which switchport a packet was captured from based on MAC address."""
        mac_upper = src_mac.upper()

        if mac_upper == self.mac_a_port1:
            return 1
        elif mac_upper == self.mac_a_port2:
            return 2
        elif mac_upper == self.mac_b_port1:
            return 3
        elif mac_upper == self.mac_b_port2:
            return 4

        # Unknown MAC - treat as port 0 (uncaptured)
        print(f"Warning: Unknown MAC address at capture analysis: {src_mac}")
        return 0

    def _determine_capture_port(self, src_mac: str, dst_mac: str) -> int:
        """Determine which switchport a packet was captured from based on MAC address pair."""
        mac_upper_src = src_mac.upper()
        mac_upper_dst = dst_mac.upper()
        
        # Check if this is Port 1 (MAC_A_PORT1 + MAC_B_PORT1)
        if (mac_upper_src == self.mac_a_port1 and mac_upper_dst == self.mac_b_port1) or \
           (mac_upper_src == self.mac_b_port1 and mac_upper_dst == self.mac_a_port1):
            return 1
        
        # Check if this is Port 2 (MAC_A_PORT2 + MAC_B_PORT2)  
        if (mac_upper_src == self.mac_a_port2 and mac_upper_dst == self.mac_b_port2) or \
           (mac_upper_src == self.mac_b_port2 and mac_upper_dst == self.mac_a_port2):
            return 2
        
        # Unknown MAC pair - treat as port 0 (uncaptured)
        print(f"Warning: Unknown MAC pair at capture analysis: {src_mac} -> {dst_mac}")
        return 0

    def _match_packets_by_5tuple(self, packets_a: List[Packet], packets_b: List[Packet]) -> Tuple[List[Tuple[Packet, Packet]], int]:
        """
        Match packets captured at different switchports for the same connection in the same direction.
        
        For A->B traffic: Port 1 captures (MAC_A_PORT1<->MAC_B_PORT1) match with Port 2 captures (MAC_A_PORT2<->MAC_B_PORT2).
        For B->A traffic: Port 2 captures (MAC_A_PORT2<->MAC_B_PORT2) match with Port 1 captures (MAC_A_PORT1<->MAC_B_PORT1).
        
        Returns:
            - matched_pairs: List of (packet_from_port1, packet_from_port2) tuples  
            - unmatched_count: Number of packets that could not be matched
        """
        matched_pairs = []
        
        # Helper to extract unique key for matching (5-tuple + IP.ID)
        def get_key(pkt):
            """Extract a unique key for packets in the same connection.
            
            Key = (src_ip, src_port, dst_ip, dst_port, protocol, ip_id)
            This ensures we match every individual packet, not just flows with same ports.
            """
            return (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.protocol, int(pkt.ip_id))
        
        # Determine capture port based on MAC address PAIR (both src and dst)
        def get_capture_port(pkt):
            return self._determine_capture_port(pkt.src_mac, pkt.dst_mac)

        # Process A->B direction: Port 1 -> Port 2
        a_to_b_packets = [p for p in packets_a + packets_b if p.src_ip == self.host_a_ip and p.dst_ip == self.host_b_ip]
        
        print(f"DEBUG A->B total packets: {len(a_to_b_packets)}")
        
        # Group by port number (1 or 2)
        groups_by_port = {}
        for pkt in a_to_b_packets:
            port = get_capture_port(pkt)
            key = f"a_to_b_p{port}"
            if key not in groups_by_port:
                groups_by_port[key] = []
            groups_by_port[key].append(pkt)
        
        # Match Port 1 packets with Port 2 packets by 5-tuple
        p1_packets_a_to_b = groups_by_port.get('a_to_b_p1', [])
        p2_packets_a_to_b = groups_by_port.get('a_to_b_p2', [])
        
        print(f"DEBUG A->B Port 1: {len(p1_packets_a_to_b)}, Port 2: {len(p2_packets_a_to_b)}")
        
        # Show sample keys from each port
        if p1_packets_a_to_b:
            key1 = get_key(p1_packets_a_to_b[0])
            print(f"DEBUG A->B Sample Port 1 key (frame {p1_packets_a_to_b[0].packet_num}): {key1}")
        
        if p2_packets_a_to_b:
            key2 = get_key(p2_packets_a_to_b[0])
            print(f"DEBUG A->B Sample Port 2 key (frame {p2_packets_a_to_b[0].packet_num}): {key2}")
        
        if p1_packets_a_to_b and p2_packets_a_to_b:
            # Build lookup by 5-tuple for Port 1 - store as list of packets per key
            lookup_p1 = defaultdict(list)
            for pkt in p1_packets_a_to_b:
                key = get_key(pkt)
                if key not in lookup_p1:
                    lookup_p1[key] = []
                lookup_p1[key].append(pkt)

            # Build lookup by 5-tuple for Port 2 - store as list of packets per key
            lookup_p2 = defaultdict(list)
            for pkt in p2_packets_a_to_b:
                key = get_key(pkt)
                if key not in lookup_p2:
                    lookup_p2[key] = []
                lookup_p2[key].append(pkt)

            # For each connection (5-tuple), match packets sequentially by timestamp
            print(f"DEBUG A->B Port 1 unique keys: {len(lookup_p1)}, Port 2 unique keys: {len(lookup_p2)}")
            for key in lookup_p1.keys():
                pkts_p1 = sorted(lookup_p1[key], key=lambda p: p.timestamp)
                pkts_p2 = sorted(lookup_p2.get(key, []), key=lambda p: p.timestamp)
                
                # Match consecutive packets (1-to-1 pairing based on timestamp order)
                for pkt_p1, pkt_p2 in zip(pkts_p1, pkts_p2):
                    matched_pairs.append((pkt_p1, pkt_p2))
        
        print(f"DEBUG A->B matched pairs: {len(matched_pairs)}")

        # Process B->A direction (Host B to Host A)  
        b_to_a_packets = [p for p in packets_a + packets_b if p.src_ip == self.host_b_ip and p.dst_ip == self.host_a_ip]
        
        groups_by_port = {}
        for pkt in b_to_a_packets:
            port = get_capture_port(pkt)
            key = f"b_to_a_p{port}"
            if key not in groups_by_port:
                groups_by_port[key] = []
            groups_by_port[key].append(pkt)
        
        # Match Port 2 packets with Port 1 packets by 5-tuple
        p2_packets_b_to_a = groups_by_port.get('b_to_a_p2', [])
        p1_packets_b_to_a = groups_by_port.get('b_to_a_p1', [])
        
        print(f"DEBUG B->A Port 2: {len(p2_packets_b_to_a)}, Port 1: {len(p1_packets_b_to_a)}")
        
        if p2_packets_b_to_a and p1_packets_b_to_a:
            lookup_p2 = defaultdict(list)
            for pkt in p2_packets_b_to_a:
                key = get_key(pkt)
                
                if key not in lookup_p2:
                    lookup_p2[key] = []
                lookup_p2[key].append(pkt)
            
            # Show sample B->A keys
            if p2_packets_b_to_a:
                print(f"DEBUG B->A Sample Port 2 key (frame {p2_packets_b_to_a[0].packet_num}): {get_key(p2_packets_b_to_a[0])}")
            
            # Build lookup by 5-tuple for Port 1 (destination side for B->A)
            lookup_p1 = defaultdict(list)
            for pkt in p1_packets_b_to_a:
                key = get_key(pkt)
                
                if key not in lookup_p1:
                    lookup_p1[key] = []
                lookup_p1[key].append(pkt)
            
            # Show sample B->A Port 1 keys and count unique keys
            if p1_packets_b_to_a:
                print(f"DEBUG B->A Sample Port 1 key (frame {p1_packets_b_to_a[0].packet_num}): {get_key(p1_packets_b_to_a[0])}")
            
            # For each connection (5-tuple), match packets sequentially by timestamp
            print(f"DEBUG B->A Port 2 unique keys: {len(lookup_p2)}, Port 1 unique keys: {len(lookup_p1)}")
            for key in lookup_p2.keys():
                pkts_p2 = sorted(lookup_p2[key], key=lambda p: p.timestamp)
                pkts_p1 = sorted(lookup_p1.get(key, []), key=lambda p: p.timestamp)
                
                # Match consecutive packets (1-to-1 pairing based on timestamp order)
                for pkt_p2, pkt_p1 in zip(pkts_p2, pkts_p1):
                    matched_pairs.append((pkt_p2, pkt_p1))
        
        print(f"DEBUG B->A matched pairs: {len(matched_pairs)}")

        unmatched_count = len(packets_a) + len(packets_b) - 2 * len(matched_pairs)
        return matched_pairs, unmatched_count
    
    def calculate_flow_statistics(self):
        """Calculate statistics for each unidirectional flow."""
        flows = {}
        
        # Helper function to determine capture port from MAC pair
        def get_capture_port(src_mac, dst_mac) -> int:
            return self._determine_capture_port(src_mac, dst_mac)

        # Process A->B direction (Host A to Host B)
        a_to_b_packets = [p for p in self.packets[self.host_a_ip]
                         if p.src_ip == self.host_a_ip and p.dst_ip == self.host_b_ip]

        if a_to_b_packets:
            flows['A->B'] = FlowStats()
            
            # Get matched pairs - these are the only packets we use for statistics
            # For A->B: Port 1 is source side, Port 2 is destination side
            matched_pairs, _ = self._match_packets_by_5tuple(
                [p for p in a_to_b_packets if get_capture_port(p.src_mac, p.dst_mac) == 1],  
                [p for p in a_to_b_packets if get_capture_port(p.src_mac, p.dst_mac) == 2]   
            )

            # Count packets at source port (Port 1) and destination port (Port 2) BEFORE matching
            flows['A->B'].packets_at_source_port = len([p for p in a_to_b_packets if get_capture_port(p.src_mac, p.dst_mac) == 1])
            flows['A->B'].packets_at_dest_port = len([p for p in a_to_b_packets if get_capture_port(p.src_mac, p.dst_mac) == 2])
            
            # Calculate total bytes at source port from matched packets
            for pkt_p1, pkt_p2 in matched_pairs:
                flows['A->B'].bytes_at_source_port += (pkt_p1.layer3_len + 20)  # IP header + payload
            
            # Calculate infrastructure transit latency using ONLY matched pairs
            for pkt_p1, pkt_p2 in matched_pairs:
                transit_delay = max(0, (pkt_p2.timestamp - pkt_p1.timestamp)) * 1000  # Convert to ms
                flows['A->B'].latencies.append(transit_delay)

        # Process B->A direction (Host B to Host A)
        b_to_a_packets = [p for p in self.packets[self.host_b_ip]
                         if p.src_ip == self.host_b_ip and p.dst_ip == self.host_a_ip]

        if b_to_a_packets:
            flows['B->A'] = FlowStats()
            
            # Get matched pairs - these are the only packets we use for statistics
            # For B->A: Port 2 is source side, Port 1 is destination side
            matched_pairs, _ = self._match_packets_by_5tuple(
                [p for p in b_to_a_packets if get_capture_port(p.src_mac, p.dst_mac) == 2],  
                [p for p in b_to_a_packets if get_capture_port(p.src_mac, p.dst_mac) == 1]   
            )

            # Count packets at source port (Port 2) and destination port (Port 1) BEFORE matching
            flows['B->A'].packets_at_source_port = len([p for p in b_to_a_packets if get_capture_port(p.src_mac, p.dst_mac) == 2])
            flows['B->A'].packets_at_dest_port = len([p for p in b_to_a_packets if get_capture_port(p.src_mac, p.dst_mac) == 1])
            
            # Calculate total bytes at source port from matched packets
            for pkt_p2, pkt_p1 in matched_pairs:
                flows['B->A'].bytes_at_source_port += (pkt_p2.layer3_len + 20)
            
            # Calculate infrastructure transit latency using ONLY matched pairs
            for pkt_p2, pkt_p1 in matched_pairs:
                transit_delay = max(0, (pkt_p1.timestamp - pkt_p2.timestamp)) * 1000
                flows['B->A'].latencies.append(transit_delay)

        self.stats = flows
        
        # Calculate bandwidth from bytes captured at source port for each direction
        if 'A->B' in flows:
            duration = flows['A->B'].duration / 1000.0
            if duration > 0 and flows['A->B'].bytes_at_source_port > 0:
                flows['A->B'].bandwidth_bps = (flows['A->B'].bytes_at_source_port * 8) / duration

        if 'B->A' in flows:
            duration = flows['B->A'].duration / 1000.0
            if duration > 0 and flows['B->A'].bytes_at_source_port > 0:
                flows['B->A'].bandwidth_bps = (flows['B->A'].bytes_at_source_port * 8) / duration

    def calculate_bandwidth(self):
        """Calculate bandwidth for each flow based on bytes at source port."""
        if not self.stats:
            return

        for direction, stats in self.stats.items():
            duration = stats.duration / 1000.0  # Convert to seconds
            if duration > 0 and hasattr(stats, 'bytes_at_source_port') and stats.bytes_at_source_port > 0:
                stats.bandwidth_bps = (stats.bytes_at_source_port * 8) / duration

    def print_results(self):
        """Print analysis results in a formatted table."""
        print("\n" + "="*80)
        print("TRAFFIC ANALYSIS RESULTS")
        print("="*80)

        if not self.stats:
            print("No traffic data found between the specified hosts.")
            return
        
        # Print per-direction statistics (no cumulative/round-trip as requested)
        print("\n--- Statistics ---\n")
        print(f"{'Direction':<12} {'source packets captured':>24} {'destination packets captured':>30} {'packets lost':>14} {'Loss Rate %':>12} {'Avg Latency (ms)':>18} {'Bandwidth (Mbps)':>18}")
        print("-"*125)

        for direction, stats in self.stats.items():
            # Calculate bandwidth in Mbps
            if hasattr(stats, 'bandwidth_bps'):
                bandwidth_mbps = stats.bandwidth_bps / 1_000_000
            else:
                bandwidth_mbps = 0.0
            
            loss_rate = f"{stats.loss_rate:.2f}"
            
            print(f"{direction:<12} {stats.packets_at_source_port:>24} {stats.packets_at_dest_port:>30} {abs(stats.packets_at_source_port - stats.packets_at_dest_port):>14} {loss_rate:>12}  {stats.avg_latency_ms:>18.3f}  {bandwidth_mbps:>18.4f}")

        # Print detailed packet-by-packet analysis if requested or for debugging
        print("\n--- Detailed Packet Analysis ---\n")
        self._print_packet_details()

    def _print_packet_details(self):
        """Print detailed matching table - one row per Port 1 packet, showing Port 2 match if found."""
        
        # Collect all A->B and B->A packets
        a_to_b_packets = [p for p in self.packets[self.host_a_ip]
                         if p.src_ip == self.host_a_ip and p.dst_ip == self.host_b_ip]

        b_to_a_packets = [p for p in self.packets[self.host_b_ip]
                         if p.src_ip == self.host_b_ip and p.dst_ip == self.host_a_ip]

        # Helper to extract 5-tuple + IP.ID as unique identifier (src_ip, src_port, dst_ip, dst_port, protocol, ip_id)
        def get_key(pkt):
            return (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.protocol, pkt.ip_id)

        # Helper to determine capture port from MAC pair  
        def get_capture_port(pkt):
            return self._determine_capture_port(pkt.src_mac, pkt.dst_mac)

        print("\n--- Detailed Packet Analysis ---\n")
        
        # Process A->B: Port 1 (source capture point) -> Port 2 (destination capture point)
        a_to_b_by_5tuple = defaultdict(lambda: {"port1": [], "port2": []})
        for pkt in a_to_b_packets:
            key = get_key(pkt)
            port = get_capture_port(pkt)
            if port == 1:
                a_to_b_by_5tuple[key]["port1"].append(pkt)
            elif port == 2:
                a_to_b_by_5tuple[key]["port2"].append(pkt)

        # Build lookup table for Port 2 packets by 5-tuple key
        p2_lookup = {}
        for pkt in a_to_b_packets:
            if get_capture_port(pkt) == 2:
                key = get_key(pkt)
                if key not in p2_lookup:
                    p2_lookup[key] = []
                p2_lookup[key].append(pkt)

        print(f"{'Direction':<8} {'Unique ID (src_ip:sport>dst_ip:dport):protocol:ip_id':<60} {'Packet # Port 1':<20} {'Time Port 1 (s)':<17} {'Size Port 1':<15} {'Packet # Port 2':<20} {'Time Port 2 (s)':<17} {'Size Port 2':<15} {'Delta (ms)':>14}")
        print("-"*208)

        # For each unique connection, show first packet from Port 1 and its match at Port 2 (if exists)
        for key in sorted(a_to_b_by_5tuple.keys()):
            pkts_p1 = sorted(a_to_b_by_5tuple[key]["port1"], key=lambda p: p.timestamp)
            pkts_p2 = sorted(a_to_b_by_5tuple[key]["port2"], key=lambda p: p.timestamp)

            if pkts_p1 and pkts_p2:
                # Get first packet from Port 1 (source capture point for A->B)
                pkt_p1 = pkts_p1[0]
                
                # Find matching packets at Port 2 - use the same 5-tuple key
                matching_pkts_p2 = p2_lookup.get(key, [])
                
                if matching_pkts_p2:
                    # Get first matching packet from Port 2
                    pkt_p2 = matching_pkts_p2[0]
                    
                    delay_ms = round((pkt_p2.timestamp - pkt_p1.timestamp) * 1000, 3)
                    # Show full unique identifier: src_ip:sport>dst_ip:dport:protocol:ip_id
                    unique_id = f"{pkt_p1.src_ip}:{pkt_p1.src_port}->{pkt_p1.dst_ip}:{pkt_p1.dst_port}:{pkt_p1.protocol}:{hex(pkt_p1.ip_id)}"
                    print(f"A->B     {unique_id:<60} {pkts_p1[0].packet_num:>12} {pkt_p1.timestamp:>20.6f} {pkt_p1.layer3_len:>13} {pkt_p2.packet_num:>12} {pkt_p2.timestamp:>20.6f} {pkt_p2.layer3_len:>13} {delay_ms:>14.3f}")
                else:
                    # No match found - lost packet
                    unique_id = f"{pkt_p1.src_ip}:{pkt_p1.src_port}->{pkt_p1.dst_ip}:{pkt_p1.dst_port}:{pkt_p1.protocol}:{hex(pkt_p1.ip_id)}"
                    print(f"A->B     {unique_id:<60} {pkts_p1[0].packet_num:>12} {pkt_p1.timestamp:>20.6f} {pkt_p1.layer3_len:>13} {'N/A':<20} {'N/A':<17} {'N/A':<15} {'N/A':>14}")

        # Process B->A: Port 2 (source capture point) -> Port 1 (destination capture point)
        b_to_a_by_5tuple = defaultdict(lambda: {"port2": [], "port1": []})
        for pkt in b_to_a_packets:
            key = get_key(pkt)
            port = get_capture_port(pkt)
            if port == 2:
                b_to_a_by_5tuple[key]["port2"].append(pkt)
            elif port == 1:
                b_to_a_by_5tuple[key]["port1"].append(pkt)

        # Build lookup table for Port 1 packets by 5-tuple key
        p1_lookup = {}
        for pkt in b_to_a_packets:
            if get_capture_port(pkt) == 1:
                key = get_key(pkt)
                if key not in p1_lookup:
                    p1_lookup[key] = []
                p1_lookup[key].append(pkt)

        print(f"\n{'Direction':<8} {'Unique ID (src_ip:sport>dst_ip:dport):protocol:ip_id':<60} {'Packet # Port 2':<20} {'Time Port 2 (s)':<17} {'Size Port 2':<15} {'Packet # Port 1':<20} {'Time Port 1 (s)':<17} {'Size Port 1':<15} {'Delta (ms)':>14}")
        print("-"*208)

        # For each unique connection, show first packet from Port 2 and its match at Port 1 (if exists)
        for key in sorted(b_to_a_by_5tuple.keys()):
            pkts_p2 = sorted(b_to_a_by_5tuple[key]["port2"], key=lambda p: p.timestamp)
            pkts_p1 = sorted(b_to_a_by_5tuple[key]["port1"], key=lambda p: p.timestamp)

            if pkts_p2 and pkts_p1:
                # Get first packet from Port 2 (source capture point for B->A)
                pkt_p2 = pkts_p2[0]
                
                # Find matching packets at Port 1 - use the same 5-tuple key
                matching_pkts_p1 = p1_lookup.get(key, [])
                
                if matching_pkts_p1:
                    # Get first matching packet from Port 1
                    pkt_p1 = matching_pkts_p1[0]
                    
                    delay_ms = round((pkt_p1.timestamp - pkt_p2.timestamp) * 1000, 3)
                    # Show full unique identifier: src_ip:sport>dst_ip:dport:protocol:ip_id
                    unique_id = f"{pkt_p2.src_ip}:{pkt_p2.src_port}->{pkt_p2.dst_ip}:{pkt_p2.dst_port}:{pkt_p2.protocol}:{hex(pkt_p2.ip_id)}"
                    print(f"B->A     {unique_id:<60} {pkts_p2[0].packet_num:>12} {pkt_p2.timestamp:>20.6f} {pkt_p2.layer3_len:>13} {pkt_p1.packet_num:>12} {pkt_p1.timestamp:>20.6f} {pkt_p1.layer3_len:>13} {delay_ms:>14.3f}")
                else:
                    # No match found - lost packet
                    unique_id = f"{pkt_p2.src_ip}:{pkt_p2.src_port}->{pkt_p2.dst_ip}:{pkt_p2.dst_port}:{pkt_p2.protocol}:{hex(pkt_p2.ip_id)}"
                    print(f"B->A     {unique_id:<60} {pkts_p2[0].packet_num:>12} {pkt_p2.timestamp:>20.6f} {pkt_p2.layer3_len:>13} {'N/A':<20} {'N/A':<17} {'N/A':<15} {'N/A':>14}")
def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Analyze bidirectional traffic between two hosts in a pcap file"
    )
    parser.add_argument(
        "--input", "-i",
        required=True,
        help="Path to the .pcap file to analyze"
    )

    args = parser.parse_args()

    try:
        analyzer = PcapTrafficAnalyzer()

        # Load and parse pcap file
        print(f"Analyzing traffic between {analyzer.host_a_ip} and {analyzer.host_b_ip}")
        analyzer.load_pcap(args.input)

        if not analyzer.packets:
            print("Error: No packets found matching the configured hosts.")
            print(f"  Configured: {analyzer.host_a_ip} <-> {analyzer.host_b_ip}")
            return 1

        # Calculate statistics
        print("Calculating flow statistics...")
        analyzer.calculate_flow_statistics()
        analyzer.calculate_bandwidth()

        # Print results
        analyzer.print_results()

    except FileNotFoundError as e:
        print(f"Error: {e}")
        return 1
    except ValueError as e:
        print(f"Configuration Error: {e}")
        print("\nPlease create a .env file with the following variables:")
        print("HOST_A_IP=<source_ip>")
        print("HOST_B_IP=<destination_ip>")
        print("MAC_A_PORT1=<mac_at_port_1>")
        print("MAC_A_PORT2=<mac_at_port_2>")
        print("MAC_B_PORT1=<mac_of_host_b_at_port_1>")
        print("MAC_B_PORT2=<mac_of_host_b_at_port_2>")
        return 1
    except Exception as e:
        print(f"Unexpected error: {e}")
        import traceback
        traceback.print_exc()
        return 1

    return 0


if __name__ == "__main__":
    exit(main())
