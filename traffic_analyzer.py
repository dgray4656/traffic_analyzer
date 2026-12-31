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
        total = self.packets_at_source_port + self.packets_at_dest_port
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
            
            # Pre-read ALL packets into list to avoid EOF issue on second iteration
            all_packets_list = []
            with open(path, "rb") as f2:
                pcap2 = dpkt.pcap.Reader(f2)
                for ts, buf in pcap2:
                    all_packets_list.append((ts, buf))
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

            # Pre-load all packets to avoid EOF issue on second iteration
            all_packets_list = []
            with open(path, "rb") as f:
                pcap2 = dpkt.pcap.Reader(f)
                for ts, buf in pcap2:
                    all_packets_list.append((ts, buf))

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

                layer4_info = ""
                if isinstance(ip.data, dpkt.tcp.TCP):
                    tcp = ip.data
                    layer4_info = f"TCP {tcp.sport}->{tcp.dport}"
                elif isinstance(ip.data, dpkt.udp.UDP):
                    udp = ip.data
                    layer4_info = f"UDP {udp.sport}->{udp.dport}"

                parsed_packet = Packet(
                    timestamp=ts,
                    src_mac=eth.src.hex().upper(),
                    dst_mac=eth.dst.hex().upper(),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    ip_id=int(ip.id),
                    protocol="TCP" if isinstance(ip.data, dpkt.tcp.TCP) else ("UDP" if isinstance(ip.data, dpkt.udp.UDP) else "ICMP"),
                    layer3_len=len(ip.data),
                    layer4_info=layer4_info
                )

                self.packets[src_ip].append(parsed_packet)
                filtered_count += 1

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

            # First pass: count and collect info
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

            # Second pass - filter for our hosts only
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

                    layer4_info = ""
                    if isinstance(ip.data, dpkt.tcp.TCP):
                        tcp = ip.data
                        layer4_info = f"TCP {tcp.sport}->{tcp.dport}"
                    elif isinstance(ip.data, dpkt.udp.UDP):
                        udp = ip.data
                        layer4_info = f"UDP {udp.sport}->{udp.dport}"

                    parsed_packet = Packet(
                        timestamp=ts_sec + ts_usec / 1000000.0,
                        src_mac=src_mac,
                        dst_mac=dst_mac,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        ip_id=int(ip.id),
                        protocol="TCP" if isinstance(ip.data, dpkt.tcp.TCP) else ("UDP" if isinstance(ip.data, dpkt.udp.UDP) else "ICMP"),
                        layer3_len=len(ip.data),
                        layer4_info=layer4_info
                    )

                    self.packets[src_ip].append(parsed_packet)
                    filtered_count += 1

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
        
        # Helper to extract 5-tuple key for matching (src_ip, src_port, dst_ip, dst_port, protocol)
        def get_key(pkt):
            if hasattr(pkt, "layer3") and pkt.layer3 is not None:
                l3 = pkt.layer3
                
                src_ip = getattr(l3, "src", None)
                dst_ip = getattr(l3, "dst", None)
                
                # Get transport layer (TCP/UDP)  
                src_port = None
                dst_port = None
                protocol = 0
                
                if hasattr(pkt, "layer4") and pkt.layer4 is not None:
                    l4 = pkt.layer4
                    
                    if isinstance(l4, dpkt.tcp.TCP):
                        protocol = 6
                        src_port = getattr(l4, "sport", 0)
                        dst_port = getattr(l4, "dport", 0)
                    elif isinstance(l4, dpkt.udp.UDP):
                        protocol = 17
                        src_port = getattr(l4, "sport", 0)
                        dst_port = getattr(l4, "dport", 0)
                
                return (src_ip, src_port, dst_ip, dst_port, protocol)
            else:
                # Debug: print packet attributes - check if layer3/layer4 exist as attributes at all
                has_layer3 = hasattr(pkt, 'layer3')
                has_layer4 = hasattr(pkt, 'layer4')
                
                # Try accessing directly
                try:
                    l3_val = pkt.layer3
                    l4_val = getattr(pkt, 'layer4', None)
                except Exception as e:
                    l3_val = f"ERROR: {e}"
                    l4_val = "ERROR"
                
                print(f"DEBUG get_key: has_layer3={has_layer3}, has_layer4={has_layer4}, layer3 type={type(pkt.layer3).__name__ if hasattr(pkt, 'layer3') else 'N/A'}, layer4 type={type(l4_val).__name__ if l4_val is not None and isinstance(l4_val, str) else (type(l4_val).__name__ if l4_val is not None else 'NoneType')}")
                
                return None
        
        # Determine capture port based on MAC address PAIR (both src and dst)
        def get_capture_port(pkt):
            return self._determine_capture_port(pkt.src_mac, pkt.dst_mac)

        # Process A->B direction: Port 1 -> Port 2
        a_to_b_packets = [p for p in packets_a + packets_b if p.src_ip == self.host_a_ip and p.dst_ip == self.host_b_ip]
        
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
        
        if p1_packets_a_to_b and p2_packets_a_to_b:
            # Debug: print counts before matching
            print(f"  A->B Port 1 packets for matching: {len(p1_packets_a_to_b)}")
            print(f"  A->B Port 2 packets for matching: {len(p2_packets_a_to_b)}")
            
            # Build lookup by 5-tuple for Port 1, skip packets without valid key
            lookup_p1 = {}
            p1_with_keys = 0
            for pkt in p1_packets_a_to_b:
                key = get_key(pkt)
                if key is None:
                    continue  # Skip packets without layer 3/4 data
                
                p1_with_keys += 1
                if key not in lookup_p1:
                    lookup_p1[key] = []
                lookup_p1[key].append(pkt)
            
            print(f"  A->B Port 1 packets with valid keys: {p1_with_keys}")
            print(f"  A->B Port 1 unique 5-tuples: {len(lookup_p1)}")

            # Match with Port 2 packets that have same 5-tuple (same connection!)
            p2_with_keys = 0
            for pkt in p2_packets_a_to_b:
                key = get_key(pkt)
                if key is None:
                    continue
                p2_with_keys += 1
            
            print(f"  A->B Port 2 packets with valid keys: {p2_with_keys}")

            # Count matches found
            total_matches = 0
            for key, pkts_p1 in lookup_p1.items():
                matching_p2 = [p for p in p2_packets_a_to_b if get_key(p) == key]
                total_matches += len(pkts_p1) * len(matching_p2)
                for pkt_p1 in pkts_p1:
                    for pkt_p2 in matching_p2:
                        matched_pairs.append((pkt_p1, pkt_p2))
            
            print(f"  A->B Total matches found: {total_matches}")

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
        
        if p2_packets_b_to_a and p1_packets_b_to_a:
            # Build lookup by 5-tuple for Port 2 (source side for B->A), skip packets without valid key
            lookup_p2 = {}
            for pkt in p2_packets_b_to_a:
                key = get_key(pkt)
                if key is None:
                    continue  # Skip packets without layer 3/4 data
                
                if key not in lookup_p2:
                    lookup_p2[key] = []
                lookup_p2[key].append(pkt)
            
            # Match with Port 1 packets that have same 5-tuple (same connection!)
            for key, pkts_p2 in lookup_p2.items():
                matching_p1 = [p for p in p1_packets_b_to_a if get_key(p) == key]
                for pkt_p2 in pkts_p2:
                    for pkt_p1 in matching_p1:
                        matched_pairs.append((pkt_p2, pkt_p1))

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
            
            # Count packets at Port 1 (source) vs Port 2 (destination)
            port1_count = 0
            port2_count = 0
            total_bytes_at_port1 = 0
            
            for pkt in a_to_b_packets:
                port = get_capture_port(pkt.src_mac, pkt.dst_mac)
                
                if port == 1:  # Port 1 = source capture point for A->B
                    flows['A->B'].packets_at_source_port += 1
                    total_bytes_at_port1 += (pkt.layer3_len + 20)  # IP header + payload
                elif port == 2:  # Port 2 = destination capture point for A->B
                    flows['A->B'].packets_at_dest_port += 1
                
                # Track timestamps from both ports
                if pkt.timestamp < flows['A->B'].first_seen or flows['A->B'].first_seen == float('inf'):
                    flows['A->B'].first_seen = pkt.timestamp
                if pkt.timestamp > flows['A->B'].last_seen:
                    flows['A->B'].last_seen = pkt.timestamp

            # Calculate transit latency using matched pairs (Port 1 -> Port 2)
            matched_pairs, _ = self._match_packets_by_5tuple(
                [p for p in a_to_b_packets if get_capture_port(p.src_mac, p.dst_mac) == 1],
                [p for p in a_to_b_packets if get_capture_port(p.src_mac, p.dst_mac) == 2]
            )

            # Calculate infrastructure transit latency (Port 1 -> Port 2 delay)
            for pkt_p1, pkt_p2 in matched_pairs:
                transit_delay = max(0, (pkt_p2.timestamp - pkt_p1.timestamp)) * 1000  # Convert to ms
                flows['A->B'].latencies.append(transit_delay)

        # Process B->A direction (Host B to Host A)
        b_to_a_packets = [p for p in self.packets[self.host_b_ip]
                         if p.src_ip == self.host_b_ip and p.dst_ip == self.host_a_ip]

        if b_to_a_packets:
            flows['B->A'] = FlowStats()
            
            # Count packets at Port 2 (source) vs Port 1 (destination) for B->A
            port2_count = 0
            port1_count = 0
            total_bytes_at_port2 = 0
            
            for pkt in b_to_a_packets:
                port = get_capture_port(pkt.src_mac, pkt.dst_mac)
                
                if port == 2:  # Port 2 = source capture point for B->A
                    flows['B->A'].packets_at_source_port += 1
                elif port == 1:  # Port 1 = destination capture point for B->A
                    flows['B->A'].packets_at_dest_port += 1
                
                # Track timestamps from both ports
                if pkt.timestamp < flows['B->A'].first_seen or flows['B->A'].first_seen == float('inf'):
                    flows['B->A'].first_seen = pkt.timestamp
                if pkt.timestamp > flows['B->A'].last_seen:
                    flows['B->A'].last_seen = pkt.timestamp

            # Match packets captured at different switchports for same connection
            matched_pairs, _ = self._match_packets_by_5tuple(
                [p for p in b_to_a_packets if get_capture_port(p.src_mac, p.dst_mac) == 2],
                [p for p in b_to_a_packets if get_capture_port(p.src_mac, p.dst_mac) == 1]
            )

            # Calculate infrastructure transit latency (Port 2 -> Port 1 delay)
            for pkt_p2, pkt_p1 in matched_pairs:
                transit_delay = max(0, (pkt_p1.timestamp - pkt_p2.timestamp)) * 1000
                flows['B->A'].latencies.append(transit_delay)

        self.stats = flows
        
        # Calculate bandwidth from bytes captured at source port for each direction
        if 'A->B' in flows:
            duration = flows['A->B'].duration / 1000.0  # Convert to seconds
            if duration > 0 and flows['A->B'].packets_at_source_port > 0:
                flows['A->B'].bandwidth_bps = (flows['A->B'].bytes_at_source_port * 8) / duration

        if 'B->A' in flows:
            duration = flows['B->A'].duration / 1000.0
            if duration > 0 and flows['B->A'].packets_at_source_port > 0:
                flows['B->A'].bandwidth_bps = (flows['B->A'].bytes_at_source_port * 8) / duration

    def calculate_bandwidth(self):
        """Calculate bandwidth for each flow."""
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
        """Print matched packet pairs with timing information."""
        a_to_b_packets = [p for p in self.packets[self.host_a_ip]
                        if p.src_ip == self.host_a_ip and p.dst_ip == self.host_b_ip]

        b_to_a_packets = [p for p in self.packets[self.host_b_ip]
                        if p.src_ip == self.host_b_ip and p.dst_ip == self.host_a_ip]

        matched_pairs, _ = self._match_packets_by_5tuple(
            [p for p in self.packets[self.host_a_ip]],  # All packets from Port A  
            [p for p in self.packets[self.host_b_ip]]   # All packets from Port B
        )

        print(f"Matched packet pairs: {len(matched_pairs)}\n")
        print(f"{'IP.ID':>10} {'Port A MAC':<25} {'Port B MAC':<25} {'Delay (ms)':>14}")
        print("-"*78)

        for pkt_p1, pkt_p2 in matched_pairs:
            delay_ms = round((pkt_p2.timestamp - pkt_p1.timestamp) * 1000, 3)
            print(f"{pkt_p1.ip_id:>10} | {pkt_p1.src_mac:<25} -> {pkt_p2.src_mac:<25} | {delay_ms:>14.3f}ms")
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
