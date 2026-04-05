#!/usr/bin/env python3
# note: synth-track amber-river
"""
Generate synthetic network traffic data for intrusion detection system.
This script creates a dataset with features that represent normal and malicious network traffic.
"""

import numpy as np
import pandas as pd
import random
import ipaddress
import os
import argparse
from datetime import datetime, timedelta

def random_ip():
    """Generate a random IP address as string."""
    return str(ipaddress.IPv4Address(random.randint(0, 2**32 - 1)))

def generate_timestamp(start_time, end_time):
    """Generate a random timestamp between start_time and end_time."""
    delta = end_time - start_time
    random_seconds = random.randint(0, int(delta.total_seconds()))
    return start_time + timedelta(seconds=random_seconds)

def generate_normal_traffic(num_samples):
    """Generate features for normal network traffic."""
    data = []
    
    # Base time for the dataset
    start_time = datetime.now() - timedelta(days=7)
    end_time = datetime.now()
    
    for _ in range(num_samples):
        timestamp = generate_timestamp(start_time, end_time)
        
        # Normal traffic tends to have:
        # - Standard protocols (HTTP, HTTPS, SSH, etc.)
        # - Regular packet sizes
        # - Expected connection durations
        # - Common ports (80, 443, 22, etc.)
        
        protocol = random.choice(['TCP', 'UDP', 'HTTP', 'HTTPS', 'SSH'])
        src_ip = random_ip()
        dst_ip = random_ip()
        
        if protocol in ['HTTP', 'HTTPS']:
            dst_port = 80 if protocol == 'HTTP' else 443
            src_port = random.randint(49152, 65535)  # Ephemeral ports
        elif protocol == 'SSH':
            dst_port = 22
            src_port = random.randint(49152, 65535)
        else:  # TCP or UDP
            src_port = random.randint(49152, 65535)
            dst_port = random.choice([80, 443, 22, 25, 53, 110, 143, 587, 993, 995])
        
        packet_size = random.randint(64, 1500)  # Normal range of packet sizes
        packet_count = random.randint(1, 100)
        
        # Normal traffic usually has lower byte counts and balanced flow
        byte_count = packet_size * packet_count
        flow_duration = random.uniform(0.1, 60)  # Up to a minute
        
        flow_rate = byte_count / flow_duration if flow_duration > 0 else 0
        
        # Normal traffic usually has lower TTL variance
        ttl = random.randint(54, 64)
        
        # Normal flag combinations
        if protocol == 'TCP':
            flags = random.choice(['SYN', 'SYN-ACK', 'ACK', 'FIN', 'PSH-ACK'])
        else:
            flags = 'N/A'
        
        # Lower error rates in normal traffic
        error_rate = random.uniform(0, 0.01)
        
        # Normal traffic has a regular inter-arrival time
        inter_arrival_time = random.uniform(0.001, 0.1)
        
        data.append({
            'timestamp': timestamp,
            'protocol': protocol,
            'src_ip': src_ip,
            'src_port': src_port,
            'dst_ip': dst_ip,
            'dst_port': dst_port,
            'packet_size': packet_size,
            'packet_count': packet_count,
            'byte_count': byte_count,
            'flow_duration': flow_duration,
            'flow_rate': flow_rate,
            'ttl': ttl,
            'flags': flags,
            'error_rate': error_rate,
            'inter_arrival_time': inter_arrival_time,
            'is_attack': 0  # Label: 0 for normal traffic
        })
    
    return data

def generate_attack_traffic(num_samples):
    """Generate features for various network attacks."""
    data = []
    attack_types = ['dos', 'portScan', 'bruteForce', 'injection', 'mitm']
    
    # Base time for the dataset
    start_time = datetime.now() - timedelta(days=7)
    end_time = datetime.now()
    
    for _ in range(num_samples):
        attack_type = random.choice(attack_types)
        timestamp = generate_timestamp(start_time, end_time)
        
        # Common features for all attacks
        src_ip = random_ip()
        dst_ip = random_ip()
        protocol = random.choice(['TCP', 'UDP', 'HTTP', 'HTTPS', 'ICMP'])
        
        # Attack-specific features
        if attack_type == 'dos':
            # DoS attacks: High packet count, consistent sizes, same destination
            packet_size = random.randint(40, 100)  # Often smaller packets
            packet_count = random.randint(1000, 10000)  # Much higher packet counts
            src_port = random.randint(49152, 65535)
            dst_port = random.choice([80, 443, 22, 25])  # Common service ports
            flow_duration = random.uniform(10, 300)  # Longer flows
            ttl = random.randint(40, 64)
            flags = 'SYN' if protocol == 'TCP' else 'N/A'  # SYN floods are common
            inter_arrival_time = random.uniform(0.0001, 0.001)  # Very rapid packets
            
        elif attack_type == 'portScan':
            # Port scans: Many destinations, low packet counts per destination
            packet_size = random.randint(40, 100)  # Smaller probe packets
            packet_count = random.randint(1, 5)  # Few packets per port
            src_port = random.randint(49152, 65535)
            dst_port = random.randint(1, 10000)  # Scanning many ports
            flow_duration = random.uniform(0.01, 1)  # Brief connections
            ttl = random.randint(40, 128)
            flags = random.choice(['SYN', 'FIN', 'NULL', 'XMAS']) if protocol == 'TCP' else 'N/A'
            inter_arrival_time = random.uniform(0.01, 0.5)  # More spaced out
            
        elif attack_type == 'bruteForce':
            # Brute force: Many attempts to same destination, auth ports
            packet_size = random.randint(60, 200)
            packet_count = random.randint(100, 1000)
            src_port = random.randint(49152, 65535)
            dst_port = random.choice([22, 23, 3389, 5900])  # SSH, Telnet, RDP, VNC
            flow_duration = random.uniform(5, 120)
            ttl = random.randint(40, 64)
            flags = 'PSH-ACK' if protocol == 'TCP' else 'N/A'  # Pushing auth data
            inter_arrival_time = random.uniform(0.5, 5)  # Login attempts timing
            
        elif attack_type == 'injection':
            # SQL/Command injection: Irregular packet sizes, specific targets
            packet_size = random.randint(500, 3000)  # Larger payloads with malicious content
            packet_count = random.randint(5, 50)
            src_port = random.randint(49152, 65535)
            dst_port = random.choice([80, 443, 8080, 8443])  # Web application ports
            flow_duration = random.uniform(1, 30)
            ttl = random.randint(40, 64)
            flags = 'PSH-ACK' if protocol == 'TCP' else 'N/A'
            inter_arrival_time = random.uniform(0.1, 2)
            
        else:  # mitm
            # Man in the middle: Variable features, often looks normal
            packet_size = random.randint(64, 1500)
            packet_count = random.randint(10, 500)
            src_port = random.randint(49152, 65535)
            dst_port = random.choice([80, 443, 22, 25, 110, 143, 993, 995])  # Various services
            flow_duration = random.uniform(5, 120)
            ttl = random.randint(40, 64)
            flags = random.choice(['ACK', 'PSH-ACK']) if protocol == 'TCP' else 'N/A'
            inter_arrival_time = random.uniform(0.01, 1)
        
        # Calculate derived features
        byte_count = packet_size * packet_count
        flow_rate = byte_count / flow_duration if flow_duration > 0 else 0
        error_rate = random.uniform(0, 0.05)  # Higher error rates in attacks
        
        data.append({
            'timestamp': timestamp,
            'protocol': protocol,
            'src_ip': src_ip,
            'src_port': src_port,
            'dst_ip': dst_ip,
            'dst_port': dst_port,
            'packet_size': packet_size,
            'packet_count': packet_count,
            'byte_count': byte_count,
            'flow_duration': flow_duration,
            'flow_rate': flow_rate,
            'ttl': ttl,
            'flags': flags,
            'error_rate': error_rate,
            'inter_arrival_time': inter_arrival_time,
            'is_attack': 1,  # Label: 1 for attack traffic
            'attack_type': attack_type  # Additional label for attack type
        })
    
    return data

def generate_dataset(normal_samples=8000, attack_samples=2000, file_path='network_traffic_data.csv'):
    """Generate a complete dataset with both normal and attack traffic."""
    normal_data = generate_normal_traffic(normal_samples)
    attack_data = generate_attack_traffic(attack_samples)
    
    # Combine the data
    all_data = normal_data + attack_data
    
    # Convert to DataFrame
    df = pd.DataFrame(all_data)
    
    # Convert timestamp to string for CSV storage
    df['timestamp'] = df['timestamp'].astype(str)
    
    # Shuffle the dataset
    df = df.sample(frac=1).reset_index(drop=True)
    
    # Save to CSV
    df.to_csv(file_path, index=False)
    print(f"Dataset saved to {file_path}")
    print(f"Total samples: {len(df)}")
    print(f"Normal traffic: {len(normal_data)}")
    print(f"Attack traffic: {len(attack_data)}")
    
    # Display dataset statistics
    print("\nDataset Statistics:")
    print(f"Features: {df.columns.tolist()}")
    print(f"Attack distribution: \n{df[df['is_attack'] == 1]['attack_type'].value_counts()}")
    
    return df

if __name__ == "__main__":
    # Parse command line arguments
    parser = argparse.ArgumentParser(description='Generate synthetic network traffic data')
    parser.add_argument('--normal', type=int, default=8000, help='Number of normal traffic samples')
    parser.add_argument('--attack', type=int, default=2000, help='Number of attack traffic samples')
    parser.add_argument('--output', type=str, default=None, help='Output file path')
    args = parser.parse_args()
    
    # Get the absolute path to the project root directory
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    
    # Set default output path if not specified
    if args.output is None:
        args.output = os.path.join(project_root, 'data', 'network_traffic_data.csv')
    
    # Create the data directory if it doesn't exist
    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    
    # Generate and save the dataset
    generate_dataset(normal_samples=args.normal, attack_samples=args.attack, file_path=args.output)
