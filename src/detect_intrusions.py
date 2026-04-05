#!/usr/bin/env python3
# note: detect-pass stone-pine
"""
Real-time network intrusion detection system using the trained model.
This script captures live network traffic, extracts features, and classifies it.
"""

import os
import time
import numpy as np
import pandas as pd
import joblib
from scapy.all import sniff, IP, TCP, UDP
import datetime
import argparse
import logging
import warnings
warnings.filterwarnings('ignore')

# Get the absolute path to the project root directory
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
log_dir = os.path.join(project_root, 'logs')
os.makedirs(log_dir, exist_ok=True)

# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join(log_dir, "ids.log")),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger("IDS")

class NetworkTrafficCapture:
    """Capture and process network traffic using Scapy."""
    
    def __init__(self, model_path, interface=None, packet_count=100):
        """Initialize the traffic capture with a trained model."""
        self.interface = interface
        self.packet_count = packet_count
        self.packets = []
        self.flows = {}  # Store flows by key (src_ip, src_port, dst_ip, dst_port, protocol)
        self.logger = logger
        
        # Get the absolute path to the project root directory
        self.project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
        
        # Create logs directory if it doesn't exist
        os.makedirs(os.path.join(self.project_root, 'logs'), exist_ok=True)
        
        self.model = self.load_model(model_path)
        
    def load_model(self, model_path):
        """Load the trained intrusion detection model."""
        self.logger.info(f"Loading model from {model_path}")
        try:
            model = joblib.load(model_path)
            return model
        except Exception as e:
            self.logger.error(f"Failed to load model: {e}")
            exit(1)
    
    def start_capture(self):
        """Start capturing packets from the network interface."""
        self.logger.info(f"Starting packet capture on interface {self.interface}, capturing {self.packet_count} packets")
        try:
            sniff(iface=self.interface, prn=self.process_packet, count=self.packet_count, store=False)
        except Exception as e:
            self.logger.error(f"Error during packet capture: {e}")
    
    def process_packet(self, packet):
        """Process a captured packet and update flow statistics."""
        if IP in packet:
            timestamp = datetime.datetime.now()
            
            # Extract basic packet info
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            ttl = packet[IP].ttl
            
            # Determine protocol and ports
            if TCP in packet:
                protocol = 'TCP'
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                flags = self.get_tcp_flags(packet[TCP].flags)
            elif UDP in packet:
                protocol = 'UDP'
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                flags = 'N/A'
            else:
                protocol = 'OTHER'
                src_port = 0
                dst_port = 0
                flags = 'N/A'
            
            # Calculate packet size
            packet_size = len(packet)
            
            # Create or update flow
            flow_key = (src_ip, src_port, dst_ip, dst_port, protocol)
            
            if flow_key not in self.flows:
                self.flows[flow_key] = {
                    'start_time': timestamp,
                    'packet_count': 1,
                    'byte_count': packet_size,
                    'last_time': timestamp,
                    'ttl': [ttl],
                    'packet_sizes': [packet_size],
                    'inter_arrival_times': [],
                    'error_count': 0,
                    'flags': flags
                }
            else:
                flow = self.flows[flow_key]
                flow['packet_count'] += 1
                flow['byte_count'] += packet_size
                
                # Calculate inter-arrival time
                delta = (timestamp - flow['last_time']).total_seconds()
                flow['inter_arrival_times'].append(delta)
                
                flow['last_time'] = timestamp
                flow['ttl'].append(ttl)
                flow['packet_sizes'].append(packet_size)
                
                # Check for possible errors (e.g., retransmissions in TCP)
                if protocol == 'TCP' and 'R' in flags:  # RST flag could indicate an error
                    flow['error_count'] += 1
                
                # If we've collected enough packets, analyze this flow
                if flow['packet_count'] >= 5:
                    self.analyze_flow(flow_key)
    
    def get_tcp_flags(self, flags):
        """Convert TCP flags to string representation."""
        flag_map = {
            'F': 'FIN',
            'S': 'SYN',
            'R': 'RST',
            'P': 'PSH',
            'A': 'ACK',
            'U': 'URG',
            'E': 'ECE',
            'C': 'CWR'
        }
        
        active_flags = []
        for f, name in flag_map.items():
            if f in str(flags):
                active_flags.append(name)
        
        return '-'.join(active_flags) if active_flags else 'NONE'
    
    def analyze_flow(self, flow_key):
        """Extract features from a flow and use the model to classify it."""
        flow = self.flows[flow_key]
        src_ip, src_port, dst_ip, dst_port, protocol = flow_key
        
        # Calculate flow duration
        flow_duration = (flow['last_time'] - flow['start_time']).total_seconds()
        if flow_duration == 0:
            flow_duration = 0.001  # Avoid division by zero
        
        # Calculate flow rate
        flow_rate = flow['byte_count'] / flow_duration
        
        # Calculate mean inter-arrival time
        mean_iat = np.mean(flow['inter_arrival_times']) if flow['inter_arrival_times'] else 0
        
        # Calculate error rate
        error_rate = flow['error_count'] / flow['packet_count'] if flow['packet_count'] > 0 else 0
        
        # Prepare features for the model
        features = {
            'protocol': protocol,
            'src_port': src_port,
            'dst_port': dst_port,
            'packet_size': np.mean(flow['packet_sizes']),
            'packet_count': flow['packet_count'],
            'byte_count': flow['byte_count'],
            'flow_duration': flow_duration,
            'flow_rate': flow_rate,
            'ttl': np.mean(flow['ttl']),
            'flags': flow['flags'],
            'error_rate': error_rate,
            'inter_arrival_time': mean_iat,
            'hour': flow['last_time'].hour,
            'day_of_week': flow['last_time'].weekday()
        }
        
        # Convert to dataframe for prediction
        df = pd.DataFrame([features])
        
        try:
            # Make prediction
            is_attack = self.model.predict(df)[0]
            attack_prob = self.model.predict_proba(df)[0][1]
            
            if is_attack:
                alert_level = "HIGH" if attack_prob > 0.8 else "MEDIUM"
                self.logger.warning(f"[{alert_level} ALERT] Possible intrusion detected!")
                self.logger.warning(f"Source: {src_ip}:{src_port} -> Destination: {dst_ip}:{dst_port}")
                self.logger.warning(f"Protocol: {protocol}, Confidence: {attack_prob:.2f}")
                self.logger.warning(f"Flow stats: {flow['packet_count']} packets, {flow['byte_count']} bytes")
                print("\n" + "!" * 50)
                print(f"ALERT: Possible intrusion detected from {src_ip}:{src_port} to {dst_ip}:{dst_port}")
                print(f"Protocol: {protocol}, Confidence: {attack_prob:.2f}")
                print("!" * 50 + "\n")
            else:
                self.logger.debug(f"Normal traffic from {src_ip}:{src_port} to {dst_ip}:{dst_port}")
                print(".", end="", flush=True)
                
            # Remove the flow to free up memory
            del self.flows[flow_key]
            
        except Exception as e:
            self.logger.error(f"Error predicting traffic: {e}")

def main():
    """Main function to start the intrusion detection system."""
    parser = argparse.ArgumentParser(description='Network Intrusion Detection System')
    parser.add_argument('--interface', '-i', help='Network interface to capture from')
    parser.add_argument('--count', '-c', type=int, default=1000, help='Number of packets to capture')
    parser.add_argument('--model', '-m', default=None, help='Path to the trained model')
    args = parser.parse_args()
    
    # Get the absolute path to the project root directory
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    
    # Set default model path if not specified
    if args.model is None:
        args.model = os.path.join(project_root, 'models', 'ids_random_forest_model.joblib')
    
    # Create logs directory if it doesn't exist
    os.makedirs(os.path.join(project_root, 'logs'), exist_ok=True)
    
    logger.info("Starting Network Intrusion Detection System")
    
    try:
        capture = NetworkTrafficCapture(
            model_path=args.model,
            interface=args.interface,
            packet_count=args.count
        )
        capture.start_capture()
    except KeyboardInterrupt:
        logger.info("IDS stopped by user.")
    except Exception as e:
        logger.error(f"Error in IDS: {e}")

if __name__ == "__main__":
    main()
