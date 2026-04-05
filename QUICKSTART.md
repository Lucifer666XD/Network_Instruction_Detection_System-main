# Quick Start Guide: AI-based Network Intrusion Detection System
<!-- note: quickstart polish moss-lane -->

This guide will help you quickly get started with the AI-based Network Intrusion Detection System.

## Step 1: Install Dependencies

First, install all the required dependencies:

```bash
pip install -r requirements.txt
```

## Step 2: Generate Sample Data

Generate synthetic network traffic data for training:

```bash
python main.py --generate
```

This will create a dataset with 8,000 normal traffic samples and 2,000 attack samples. The data will be saved to `data/network_traffic_data.csv`.

To customize the number of samples:

```bash
python main.py --generate --normal-samples 10000 --attack-samples 3000
```

## Step 3: Visualize the Data

Create visualizations of the network traffic patterns:

```bash
python main.py --visualize
```

This will generate various plots in the `data/visualizations/` directory, including:
- Traffic distribution
- Attack type distribution
- Protocol distribution
- Feature correlations
- PCA and t-SNE visualizations

## Step 4: Train the Model

Train a machine learning model to detect intrusions:

```bash
python main.py --train
```

By default, this will train a Random Forest classifier. To use a different model:

```bash
python main.py --train --model-type gradient_boosting
```

The trained model will be saved to `models/ids_random_forest_model.joblib` or `models/ids_gradient_boosting_model.joblib`.

## Step 5: Run Intrusion Detection

To detect intrusions in real-time network traffic:

```bash
sudo python main.py --detect --interface eth0
```

Replace `eth0` with your network interface. You may need to run this with `sudo` to capture packets.

## Step 6: Full Pipeline

To run the entire pipeline (generate data, visualize, and train) at once:

```bash
python main.py --full
```

## Analyzing the Results

After training, you can find evaluation metrics and visualizations in the `models/evaluation/` directory:

- `confusion_matrix.png`: Shows true/false positives and negatives
- `roc_curve.png`: Receiver Operating Characteristic curve
- `precision_recall_curve.png`: Precision vs. recall trade-off

## Customizing the System

- **Dataset Generation**: Modify `src/generate_dataset.py` to add new attack types or features
- **Model Selection**: Edit `src/train_model.py` to implement additional algorithms
- **Feature Engineering**: Enhance the preprocessing steps in `src/train_model.py`
- **Visualization**: Add more plots to `src/visualize_data.py`

## Troubleshooting

1. **Missing dependencies**: Ensure all packages in `requirements.txt` are installed
2. **Permission errors during detection**: Use `sudo` when running packet capture
3. **Memory issues with large datasets**: Reduce sample size or use a machine with more RAM
4. **Slow model training**: Try a smaller parameter grid or reduce dataset size
