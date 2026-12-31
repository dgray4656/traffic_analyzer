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
    packets_sent: int = 0
    packets_received: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    first_seen: float = field(default_factory=lambda: float('inf'))
    last_seen: float = field(default_factory=lambda: float('-inf'))
    latencies: List[float] = field(default_factory=list)

    @property
    def duration(self) -> float:
        return self.last_seen - self.first_seen if self.packets_sent > 1 else 0

    @property
    def loss_rate(self) -> float:
        """Calculate packet loss rate as percentage (0-100)."""
        total = self.packets_sent + self.packets_received
        lost = abs(self.packets_sent - self.packets_received)
        return (lost / total * 100) if total > 0 else 0.0

    @property
    def avg_latency_ms(self) -> float:
        """Calculate average round-trip latency in milliseconds."""
        if not self.latencies:
            return 0.0
        return sum(self.latencies) / len(self.latencies) * 1000

    @property
    def min_latency_ms(self) -> float:
        return min(self.latencies) * 1000 if self.latencies else 0.0

    @property
    def max_latency_ms(self) -> float:
        return max(self.latencies) * 1000 if self.latencies else 0.0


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

    def _match_packets_by_5tuple(self, packets_a: List[Packet], packets_b: List[Packet]) -> Tuple[List[Tuple[Packet, Packet]], int]:
        """
        Match packets captured at different switchports for the same connection in the same direction.

        This identifies packets traveling through infrastructure between two capture points.
        For each 5-tuple (connection), matches Port 1 captures with Port 2 captures.

        Returns:
            - matched_pairs: List of (packet_from_port1, packet_from_port2) tuples  
            - unmatched_count: Number of packets that could not be matched
        """
        matched_pairs = []
        
        # Helper to extract 5-tuple key for matching
        def get_key(pkt):
            if hasattr(pkt, "layer3") and pkt.layer3:
                l3 = pkt.layer3
                src_ip = getattr(l3, "src", None)
                dst_ip = getattr(l3, "dst", None)
                
                # Get transport layer (TCP/UDP)  
                src_port = None
                dst_port = None
                protocol = 0
                
                if hasattr(pkt, "layer4") and pkt.layer4:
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
            return None

        # Group ALL packets by direction AND capture port (MAC-based)
        def get_capture_port(pkt):
            mac_norm = pkt.src_mac.replace(":", "").upper()
            if mac_norm == self.mac_a_port1:
                return 1
            elif mac_norm == self.mac_a_port2:
                return 2
            elif mac_norm == self.mac_b_port1:
                return 3
            elif mac_norm == self.mac_b_port2:
                return 4
            else:  # Unknown MAC - treat as port 0 (uncaptured)
                print(f"Warning: Unknown MAC address at capture analysis: {pkt.src_mac}")
                return 0
        
        def group_by_direction_and_port(packets):
            """Group packets into: A->B from P1, A->B from P2, B->A from P1, B->A from P2"""
            groups = {
                'a_to_b_p1': [],
                'a_to_b_p2': [],
                'b_to_a_p1': [],
                'b_to_a_p2': []
            }
            for pkt in packets:
                direction = None
                if pkt.src_ip == self.host_a_ip and pkt.dst_ip == self.host_b_ip:
                    direction = 'a_to_b'
                elif pkt.src_ip == self.host_b_ip and pkt.dst_ip == self.host_a_ip:
                    direction = 'b_to_a'
                
                port = get_capture_port(pkt)
                key = f"{direction}_p{port}"
                groups[key].append(pkt)
            return groups

        # Match packets within each direction that have the SAME 5-tuple (same connection!)
        # Group ALL packets from both captures by direction first, then match by 5-tuple key
        for direction in ['a_to_b', 'b_to_a']:
            if direction == 'a_to_b':
                all_packets = [p for p in packets_a + packets_b 
                              if p.src_ip == self.host_a_ip and p.dst_ip == self.host_b_ip]
            else:  # b_to_a
                all_packets = [p for p in packets_a + packets_b
                              if p.src_ip == self.host_b_ip and p.dst_ip == self.host_a_ip]
            
            if not all_packets:
                continue
            
            # Build lookup by 5-tuple key, including capture port info
            lookup_by_key = {}
            for pkt in all_packets:
                key = get_key(pkt)
                port = get_capture_port(pkt)
                
                if key is None or port == 0:  # Skip unknown MACs
                    continue
                
                if key not in lookup_by_key:
                    lookup_by_key[key] = []
                lookup_by_key[key].append((pkt, port))
            
            # For each connection (5-tuple), match packets from different capture ports
            for key, pkts_with_ports in lookup_by_key.items():
                if len(pkts_with_ports) < 2:
                    continue
                
                # Sort by timestamp to get first and second packet at this connection
                sorted_pkts = sorted(pkts_with_ports, key=lambda x: x[0].timestamp)
                
                # Match consecutive packets with different source MACs (different capture points)
                for i in range(len(sorted_pkts) - 1):
                    pkt_p1, port_p1 = sorted_pkts[i]
                    pkt_p2, port_p2 = sorted_pkts[i + 1]
                    
                    # Only add if they have different source MACs (different capture points)
                    if pkt_p1.src_mac != pkt_p2.src_mac:
                        matched_pairs.append((pkt_p1, pkt_p2))

        unmatched_count = len(packets_a) + len(packets_b) - 2 * len(matched_pairs)
        return matched_pairs, unmatched_count
    def calculate_flow_statistics(self):
        """Calculate statistics for each unidirectional flow."""
        flows = {}

        # Process A->B direction (Host A to Host B)
        a_to_b_packets = [p for p in self.packets[self.host_a_ip]
                        if p.src_ip == self.host_a_ip and p.dst_ip == self.host_b_ip]

        if a_to_b_packets:
            flows['A->B'] = FlowStats()
            for pkt in a_to_b_packets:
                flow = flows['A->B']
                flow.packets_sent += 1
                flow.bytes_sent += (pkt.layer3_len + 20)  # IP header + payload
                flow.first_seen = min(flow.first_seen, pkt.timestamp) if flow.first_seen != float('inf') else pkt.timestamp
                flow.last_seen = max(flow.last_seen, pkt.timestamp)

            # Match packets captured at different switchports for same connection
            # Pass all packets from each host's capture ports (not filtered by direction)
            matched_pairs, _ = self._match_packets_by_5tuple(
                [p for p in self.packets[self.host_a_ip]],  # All packets from Port A
                [p for p in self.packets[self.host_b_ip]]   # All packets from Port B
            )

            # Calculate infrastructure transit latency (Port 1 -> Port 2 delay)
            # Each pair is (packet_at_port1, packet_at_port2) for same connection
            for pkt_p1, pkt_p2 in matched_pairs:
                transit_delay = max(0, (pkt_p2.timestamp - pkt_p1.timestamp)) * 1000  # Convert to ms
                flows['A->B'].latencies.append(rt_delay)

        # Process B->A direction (Host B to Host A)
        b_to_a_packets = [p for p in self.packets[self.host_b_ip]
                        if p.src_ip == self.host_b_ip and p.dst_ip == self.host_a_ip]

        if b_to_a_packets:
            flows['B->A'] = FlowStats()
            for pkt in b_to_a_packets:
                flow = flows['B->A']
                flow.packets_sent += 1
                flow.bytes_sent += (pkt.layer3_len + 20)  # IP header + payload
                flow.first_seen = min(flow.first_seen, pkt.timestamp) if flow.first_seen != float('inf') else pkt.timestamp
                flow.last_seen = max(flow.last_seen, pkt.timestamp)

            # Match packets captured at different switchports for same connection
            matched_pairs, _ = self._match_packets_by_5tuple(
                [p for p in self.packets[self.host_b_ip]],  # All packets from Port B  
                [p for p in self.packets[self.host_a_ip]]   # All packets from Port A
            )

            # Calculate infrastructure transit latency (Port 1 -> Port 2 delay)
            # Each pair is (packet_at_port1, packet_at_port2) for same connection
            for pkt_p1, pkt_p2 in matched_pairs:
                transit_delay = max(0, (pkt_p2.timestamp - pkt_p1.timestamp)) * 1000
                flows['B->A'].latencies.append(rt_delay)

        self.stats = flows

    def calculate_bandwidth(self):
        """Calculate bandwidth for each flow."""
        if not self.stats:
            return

        for direction, stats in self.stats.items():
            duration = stats.duration / 1000.0  # Convert to seconds
            if duration > 0 and stats.packets_sent > 0:
                stats.bandwidth_bps = (stats.bytes_sent * 8) / duration

    def print_results(self):
        """Print analysis results in a formatted table."""
        print("\n" + "="*80)
        print("TRAFFIC ANALYSIS RESULTS")
        print("="*80)

        if not self.stats:
            print("No traffic data found between the specified hosts.")
            return

        # Print per-direction statistics
        print("\n--- Directional Statistics ---\n")
        print(f"{'Direction':<12} {'Packets Sent':>12} {'Loss Rate %':>12} {'Avg Latency (ms)':>18} {'Bandwidth (Mbps)':>18}")
        print("-"*74)

        for direction, stats in self.stats.items():
            bandwidth_mbps = getattr(stats, 'bandwidth_bps', 0) / 1_000_000 if hasattr(stats, 'bandwidth_bps') else 0.0
            loss_rate = f"{stats.loss_rate:.2f}" if hasattr(stats, 'loss_rate') else "N/A"

            print(f"{direction:<12} {stats.packets_sent:>12} {loss_rate:>12} {stats.avg_latency_ms:>18.3f} {bandwidth_mbps:>18.4f}")

        # Calculate round-trip (cumulative) statistics
        if len(self.stats) >= 2:
            print("\n--- Round-Trip (Cumulative) Statistics ---\n")

            # Combine stats from both directions
            total_packets_sent = sum(s.packets_sent for s in self.stats.values())
            total_bytes_sent = sum(getattr(s, 'bytes_sent', 0) for s in self.stats.values())
            all_latencies = []

            for direction, stats in self.stats.items():
                if hasattr(stats, 'latencies'):
                    all_latencies.extend(stats.latencies)

            # Calculate cumulative loss rate (simplified: total mismatch / total)
            total_sent = sum(s.packets_sent for s in self.stats.values())
            total_received = sum(getattr(s, 'packets_received', 0) for s in self.stats.values())
            total_lost = abs(total_sent - total_received)
            cumulative_loss_rate = (total_lost / total_sent * 100) if total_sent > 0 else 0.0

            # Calculate overall duration and bandwidth
            all_first_seen = [s.first_seen for s in self.stats.values()
                           if s.first_seen != float('inf')]
            all_last_seen = [s.last_seen for s in self.stats.values()]

            overall_duration_sec = (max(all_last_seen) - min(all_first_seen)) / 1000.0 if all_first_seen and all_last_seen else 0

            cumulative_bandwidth_mbps = (total_bytes_sent * 8) / overall_duration_sec / 1_000_000 if overall_duration_sec > 0 else 0

            # Average latency across both directions
            avg_rt_latency_ms = sum(all_latencies) / len(all_latencies) if all_latencies else 0.0

            print(f"{'Direction':<12} {'Packets Sent':>12} {'Loss Rate %':>12} {'Avg Latency (ms)':>18} {'Bandwidth (Mbps)':>18}")
            print("-"*74)
            print(f"CUMULATIVE    {total_packets_sent:>12} {cumulative_loss_rate:>12.2f}  {avg_rt_latency_ms:>18.3f}  {cumulative_bandwidth_mbps:>18.4f}")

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
