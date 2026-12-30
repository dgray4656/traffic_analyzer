# Traffic Analyzer

A Python application for analyzing bidirectional network traffic between two hosts captured from different switchports in a single `.pcap` file.

## Features

- **Bidirectional Analysis**: Analyzes traffic flow in both directions (Host A → Host B and Host B → Host A)
- **Port Identification**: Uses MAC addresses to determine which switchport each packet was captured from
- **Packet Matching**: Matches packets between switchports using IP.ID field for accurate round-trip timing
- **Metrics Calculated**:
  - **Delay/Latency**: Round-trip time (RTT) in milliseconds
  - **Loss Rate**: Percentage of unmatched/packet loss
  - **Bandwidth**: Data transfer rate in Mbps

## Quick Start with uv

```bash
# Clone the repository
git clone <your-repo-url>
cd traffic-analyzer

# Create virtual environment and install dependencies
uv venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
uv pip install -e .

# Configure your network topology (copy example)
cp .env.example .env
nano .env  # Edit with your IP/MAC addresses

# Generate test data (optional)
python3 generate_test_pcap.py

# Run the analyzer
python3 traffic_analyzer.py --input test_bidirectional_traffic.pcap
```

## Requirements

Python >= 3.9
```

## Configuration

Copy `.env.example` to `.env` and fill in your network topology information:

```ini
# IP Addresses
HOST_A_IP=192.168.1.10      # Source IP for Host A
HOST_B_IP=192.168.1.20      # Destination IP for Host B

# MAC Address at Switchport 1 (Port 1)
MAC_A_PORT1=00:11:22:33:44:55   # MAC of Host A from port 1
MAC_B_PORT1=66:77:88:99:AA:BB   # MAC of Host B from port 1

# MAC Address at Switchport 2 (Port 2)
MAC_A_PORT2=CC:DD:EE:FF:00:11   # MAC of Host A from port 2
MAC_B_PORT2=22:33:44:55:66:77   # MAC of Host B from port 2
```

## GitHub Setup

To sync this project to GitHub:

```bash
# Initialize git repository (if not already done)
git init

# Add all files except .env and generated pcap files
git add .

# Commit your changes
git commit -m "Initial commit: Traffic analyzer with uv"

# Create a new repository on GitHub, then:
git remote add origin <your-github-repo-url>
git branch -M main
git push -u origin main
```

**Note**: The `.env` file is gitignored. Add your actual configuration values to the local `.env` file after cloning from GitHub.

```bash
python3 traffic_analyzer.py --input <pcap_file.pcap>
```

Example:
```bash
python3 traffic_analyzer.py -i capture_2024-12-30.pcap
```

## Output Format

The application outputs a comprehensive analysis including:

### Directional Statistics Table
| Direction | Packets Sent | Loss Rate % | Avg Latency (ms) | Bandwidth (Mbps) |
|-----------|--------------|-------------|------------------|------------------|
| A->B      | 1500         | 2.34        | 15.678           | 45.2345          |
| B->A      | 1498         | 0.13        | 16.234           | 45.0123          |

### Round-Trip (Cumulative) Statistics
| Direction | Packets Sent | Loss Rate % | Avg Latency (ms) | Bandwidth (Mbps) |
|-----------|--------------|-------------|------------------|------------------|
| CUMULATIVE| 2998         | 0.10        | 15.956           | 45.1234          |

### Detailed Packet Analysis
A table showing matched packet pairs with IP.ID, source MAC addresses from each port, and calculated delay in milliseconds.

## How It Works

1. **Packet Parsing**: Reads the `.pcap` file using Scapy and filters for packets between Host A and Host B

2. **Port Identification**: Identifies which switchport each packet was captured from by matching source MAC addresses against configured values

3. **Packet Matching**: For bidirectional analysis:
   - Groups packets by direction (A→B and B→A)
   - Matches packets using the IP.ID field to correlate round-trip exchanges
   - Calculates delay as timestamp difference between matched packet pairs

4. **Statistics Calculation**:
   - **Loss Rate**: `(packets_sent - packets_received) / total_packets × 100`
   - **Latency**: Average RTT in milliseconds from matched pairs
   - **Bandwidth**: `(bytes_sent × 8) / duration_seconds` in Mbps

5. **Summary Generation**: Provides per-direction and cumulative round-trip statistics

## Troubleshooting

### Missing Configuration Error
```
Configuration Error: Missing or invalid configuration variables
```
Ensure all six environment variables are set correctly in `.env`.

### Unknown MAC Address Warning
```
Warning: Unknown MAC address at capture analysis: XX:XX:XX:XX:XX:XX
```
The packet's source MAC doesn't match any configured port. Verify the MAC addresses in your `.env` file or add additional ports if needed.

### No Traffic Data Found
```
No traffic data found between the specified hosts.
```
Verify that:
- The IP addresses in `.env` match actual traffic in the pcap
- The captured packets are bidirectional (both directions)
- There's sufficient matching packet pairs for latency calculation

## Example .pcap File Generation

You can generate a test pcap file using Scapy:

```python
from scapy.all import *

# Configuration
host_a = "192.168.1.10"
host_b = "192.168.1.20"
mac_a_port1 = "00:11:22:33:44:55"
mac_b_port1 = "66:77:88:99:AA:BB"

# Create some test packets
packets = []

for i in range(10):
    # Host A → Host B
    pkt_a_to_b = Ether(src=mac_a_port1, dst=mac_b_port1) / \
                 IP(src=host_a, dst=host_b, id=i*100+1) / \
                 TCP(sport=1234+i, dport=80, flags="SA")
    packets.append(pkt_a_to_b)
    
    # Host B → Host A (response with slight delay)
    pkt_b_to_a = Ether(src=mac_b_port1, dst=mac_a_port1) / \
                 IP(src=host_b, dst=host_a, id=i*100+2) / \
                 TCP(sport=80, dport=1234+i, flags="A")
    packets.append(pkt_b_to_a)

# Write to pcap file
wrpcap("test_traffic.pcap", packets)
print(f"Generated test_traffic.pcap with {len(packets)} packets")
```

## License

MIT License - Feel free to modify and use as needed.
