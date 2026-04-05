#!/usr/bin/env python3
# note: runtime-pass cedar-echo
"""
Main script for the AI-based Network Intrusion Detection System.
This serves as the entry point for the system.
"""

import os
import argparse
import subprocess
import sys

def check_dependencies():
    """Check if required dependencies are installed."""
    try:
        import numpy
        import pandas
        import matplotlib
        import seaborn
        import sklearn
        import joblib
        import scapy.all
        print("All required dependencies are installed.")
        return True
    except ImportError as e:
        print(f"Missing dependency: {e}")
        print("Please install required dependencies using: pip install -r requirements.txt")
        return False

def generate_dataset(args):
    """Generate a synthetic dataset for training."""
    print("\n=== Generating Synthetic Network Traffic Dataset ===")
    
    cmd = [sys.executable, 'src/generate_dataset.py']
    if args.normal_samples:
        cmd.extend(['--normal', str(args.normal_samples)])
    if args.attack_samples:
        cmd.extend(['--attack', str(args.attack_samples)])
    
    subprocess.run(cmd)

def visualize_data(args):
    """Visualize the dataset."""
    print("\n=== Creating Data Visualizations ===")
    subprocess.run([sys.executable, 'src/visualize_data.py'])

def train_model(args):
    """Train the intrusion detection model."""
    print("\n=== Training Intrusion Detection Model ===")
    
    cmd = [sys.executable, 'src/train_model.py']
    if args.model_type:
        cmd.extend(['--model', args.model_type])
    
    subprocess.run(cmd)

def detect_intrusions(args):
    """Run the intrusion detection system on live traffic."""
    print("\n=== Starting Real-time Intrusion Detection ===")
    
    cmd = [sys.executable, 'src/detect_intrusions.py']
    
    if args.interface:
        cmd.extend(['--interface', args.interface])
    if args.count:
        cmd.extend(['--count', str(args.count)])
    if args.model:
        cmd.extend(['--model', args.model])
    
    subprocess.run(cmd)

def setup_directories():
    """Create necessary directories if they don't exist."""
    project_root = os.path.dirname(__file__)
    dirs = ['data', 'models', 'models/evaluation', 'logs', 'data/visualizations']
    for directory in dirs:
        os.makedirs(os.path.join(project_root, directory), exist_ok=True)

def main():
    """Main function to parse arguments and run the appropriate action."""
    parser = argparse.ArgumentParser(
        description='AI-based Network Intrusion Detection System',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --generate          # Generate a synthetic dataset
  python main.py --visualize         # Create data visualizations
  python main.py --train             # Train the intrusion detection model
  python main.py --detect -i eth0    # Run intrusion detection on the eth0 interface
  python main.py --full              # Run the entire pipeline (generate, visualize, train)
        """
    )
    
    # Action arguments
    action_group = parser.add_argument_group('Actions')
    action_group.add_argument('--generate', action='store_true', help='Generate synthetic dataset')
    action_group.add_argument('--visualize', action='store_true', help='Create data visualizations')
    action_group.add_argument('--train', action='store_true', help='Train intrusion detection model')
    action_group.add_argument('--detect', action='store_true', help='Run real-time intrusion detection')
    action_group.add_argument('--full', action='store_true', help='Run full pipeline: generate, visualize, and train')
    
    # Dataset generation options
    dataset_group = parser.add_argument_group('Dataset Generation Options')
    dataset_group.add_argument('--normal-samples', type=int, help='Number of normal traffic samples to generate')
    dataset_group.add_argument('--attack-samples', type=int, help='Number of attack traffic samples to generate')
    
    # Model training options
    training_group = parser.add_argument_group('Model Training Options')
    training_group.add_argument('--model-type', choices=['random_forest', 'gradient_boosting'], 
                               help='Type of model to train')
    
    # Detection options
    detection_group = parser.add_argument_group('Intrusion Detection Options')
    detection_group.add_argument('-i', '--interface', help='Network interface to capture traffic from')
    detection_group.add_argument('-c', '--count', type=int, help='Number of packets to capture')
    detection_group.add_argument('-m', '--model', help='Path to trained model file')
    
    args = parser.parse_args()
    
    # Create directories
    setup_directories()
    
    # Check dependencies
    if not check_dependencies():
        return
    
    # Determine what action(s) to take
    if args.full:
        args.generate = args.visualize = args.train = True
    
    # If no action specified, show help
    if not any([args.generate, args.visualize, args.train, args.detect]):
        parser.print_help()
        return
    
    # Run the requested actions
    if args.generate:
        generate_dataset(args)
        
    if args.visualize:
        visualize_data(args)
        
    if args.train:
        train_model(args)
        
    if args.detect:
        detect_intrusions(args)

if __name__ == "__main__":
    main()
