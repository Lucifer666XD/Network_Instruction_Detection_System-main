# AI-based Network Intrusion Detection System
<!-- note: docs-refresh blue-fern -->

An artificial intelligence-based system for detecting network intrusions by analyzing network traffic patterns.

## Overview

This project implements a machine learning-based network intrusion detection system that can:

1. Generate synthetic network traffic data for training
2. Train and evaluate machine learning models
3. Visualize network traffic patterns
4. Detect intrusions in real-time by capturing and analyzing network packets

## Features

- **Data Generation**: Creates synthetic datasets containing both normal and attack traffic patterns
- **Multiple Attack Types**: Simulates various attack types including DoS, port scanning, brute force, injection, and man-in-the-middle
- **ML-based Detection**: Uses machine learning algorithms to classify traffic as normal or malicious
- **Real-time Analysis**: Captures and analyzes live network traffic
- **Visualizations**: Provides visual analysis of network traffic patterns and model performance

## Project Structure

```
Intrusion_detection_system/
│
├── data/                      # Directory for datasets and visualizations
│   └── visualizations/        # Visualizations of the data
│
├── logs/                      # Log files for the detection system
│
├── models/                    # Trained machine learning models
│   └── evaluation/            # Model evaluation results
│
├── src/                       # Source code
│   ├── generate_dataset.py    # Script to generate synthetic training data
│   ├── train_model.py         # Script to train and evaluate the ML model
│   ├── detect_intrusions.py   # Script to detect intrusions in real-time
│   └── visualize_data.py      # Script to visualize data and results
│
├── main.py                    # Main script to run the system
└── requirements.txt           # Required Python packages
```

## Installation

1. Clone the repository:
```bash
git clone https://github.com/yourusername/Intrusion_detection_system.git
cd Intrusion_detection_system
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

### Generate Synthetic Dataset

Generate a dataset with normal and attack traffic:

```bash
python main.py --generate
```

Customize the number of samples:

```bash
python main.py --generate --normal-samples 10000 --attack-samples 2500
```

### Visualize Data

Create visualizations of the dataset:

```bash
python main.py --visualize
```

### Train the Model

Train an intrusion detection model on the dataset:

```bash
python main.py --train
```

Choose a specific model type:

```bash
python main.py --train --model-type random_forest
```

### Run Intrusion Detection

Detect intrusions in real-time network traffic:

```bash
python main.py --detect --interface eth0 --count 1000
```

### Run the Full Pipeline

Generate data, create visualizations, and train the model:

```bash
python main.py --full
```

## Dataset Features

The synthetic dataset includes the following features:

- **timestamp**: Time when the traffic was recorded
- **protocol**: Network protocol (TCP, UDP, HTTP, HTTPS, etc.)
- **src_ip**: Source IP address
- **src_port**: Source port number
- **dst_ip**: Destination IP address
- **dst_port**: Destination port number
- **packet_size**: Size of the packet in bytes
- **packet_count**: Number of packets in the flow
- **byte_count**: Total bytes transferred in the flow
- **flow_duration**: Duration of the flow in seconds
- **flow_rate**: Rate of data transfer (bytes/second)
- **ttl**: Time-to-live value in the IP header
- **flags**: TCP flags (for TCP traffic)
- **error_rate**: Rate of errors in the flow
- **inter_arrival_time**: Time between consecutive packets
- **is_attack**: Target variable (0 for normal, 1 for attack)
- **attack_type**: Type of attack (for attack traffic)

## Model Evaluation

The models are evaluated using:

- Accuracy
- Precision & Recall
- F1-Score
- Confusion Matrix
- ROC Curve
- Precision-Recall Curve

## Attack Types Simulated

1. **Denial of Service (DoS)**: High-volume traffic aimed at overwhelming services
2. **Port Scanning**: Probing ports to find vulnerabilities
3. **Brute Force**: Attempting to crack passwords through repeated attempts
4. **Injection Attacks**: SQL, command, or other injection techniques
5. **Man-in-the-Middle (MITM)**: Intercepting legitimate traffic

## Extending the Project

- Add more attack types to the synthetic data generator
- Implement additional machine learning algorithms
- Integrate with network security tools
- Develop a web interface for monitoring
- Add alerts and notifications for detected intrusions

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Acknowledgments

- Inspiration from the KDD Cup 1999 and NSL-KDD datasets
- Based on machine learning techniques for network security
