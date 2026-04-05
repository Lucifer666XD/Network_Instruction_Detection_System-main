#!/usr/bin/env python3
# note: viz-tag meadow-spark
"""
Visualize the network traffic dataset and model evaluation results.
"""

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import os
from sklearn.decomposition import PCA
from sklearn.manifold import TSNE
import warnings
warnings.filterwarnings('ignore')

def load_data(file_path):
    """Load the network traffic dataset."""
    print(f"Loading data from {file_path}...")
    df = pd.read_csv(file_path)
    print(f"Loaded {len(df)} records.")
    return df

def create_visualizations(df, output_dir):
    """Create visualizations from the dataset."""
    os.makedirs(output_dir, exist_ok=True)
    print(f"Creating visualizations in {output_dir}...")
    
    # 1. Attack vs Normal traffic distribution
    plt.figure(figsize=(10, 6))
    attack_counts = df['is_attack'].value_counts()
    plt.pie(attack_counts, labels=['Normal', 'Attack'] if attack_counts.index[0] == 0 else ['Attack', 'Normal'],
            autopct='%1.1f%%', colors=['#66b3ff', '#ff9999'])
    plt.title('Distribution of Network Traffic')
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'traffic_distribution.png'))
    plt.close()
    
    # 2. Attack types distribution (if available)
    if 'attack_type' in df.columns:
        plt.figure(figsize=(12, 6))
        attack_df = df[df['is_attack'] == 1]
        attack_type_counts = attack_df['attack_type'].value_counts()
        sns.barplot(x=attack_type_counts.index, y=attack_type_counts.values)
        plt.title('Distribution of Attack Types')
        plt.xlabel('Attack Type')
        plt.ylabel('Count')
        plt.xticks(rotation=45)
        plt.tight_layout()
        plt.savefig(os.path.join(output_dir, 'attack_types.png'))
        plt.close()
    
    # 3. Protocol distribution
    plt.figure(figsize=(10, 6))
    protocol_counts = df['protocol'].value_counts()
    sns.barplot(x=protocol_counts.index, y=protocol_counts.values)
    plt.title('Protocol Distribution')
    plt.xlabel('Protocol')
    plt.ylabel('Count')
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'protocol_distribution.png'))
    plt.close()
    
    # 4. Packet size distribution by traffic type
    plt.figure(figsize=(12, 6))
    sns.histplot(data=df, x='packet_size', hue='is_attack', bins=30, kde=True, 
                 element='step', palette=['blue', 'red'])
    plt.title('Packet Size Distribution')
    plt.xlabel('Packet Size')
    plt.ylabel('Frequency')
    plt.legend(['Normal', 'Attack'])
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'packet_size_distribution.png'))
    plt.close()
    
    # 5. Flow rate distribution
    plt.figure(figsize=(12, 6))
    sns.histplot(data=df, x='flow_rate', hue='is_attack', bins=30, 
                 element='step', palette=['blue', 'red'], log_scale=True)
    plt.title('Flow Rate Distribution')
    plt.xlabel('Flow Rate (bytes/s)')
    plt.ylabel('Frequency')
    plt.legend(['Normal', 'Attack'])
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'flow_rate_distribution.png'))
    plt.close()
    
    # 6. Packet count vs. Byte count scatter plot
    plt.figure(figsize=(10, 8))
    sns.scatterplot(data=df, x='packet_count', y='byte_count', hue='is_attack', 
                    palette=['blue', 'red'], alpha=0.6)
    plt.title('Packet Count vs. Byte Count')
    plt.xlabel('Packet Count')
    plt.ylabel('Byte Count')
    plt.legend(['Normal', 'Attack'])
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'packet_vs_byte.png'))
    plt.close()
    
    # 7. Port analysis
    plt.figure(figsize=(14, 6))
    plt.subplot(1, 2, 1)
    sns.histplot(data=df, x='dst_port', hue='is_attack', log_scale=True, bins=20,
                element='step', palette=['blue', 'red'])
    plt.title('Destination Port Distribution')
    plt.xlabel('Destination Port')
    plt.ylabel('Frequency')
    
    plt.subplot(1, 2, 2)
    sns.histplot(data=df, x='src_port', hue='is_attack', log_scale=True, bins=20,
                element='step', palette=['blue', 'red'])
    plt.title('Source Port Distribution')
    plt.xlabel('Source Port')
    plt.ylabel('Frequency')
    
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'port_distribution.png'))
    plt.close()
    
    # 8. Dimensionality reduction for visualization (PCA)
    numeric_features = df.select_dtypes(include=['int64', 'float64']).drop(['is_attack'], axis=1, errors='ignore')
    
    # Standardize the data
    from sklearn.preprocessing import StandardScaler
    scaler = StandardScaler()
    scaled_features = scaler.fit_transform(numeric_features)
    
    # Apply PCA
    pca = PCA(n_components=2)
    pca_result = pca.fit_transform(scaled_features)
    
    # Create DataFrame for plotting
    pca_df = pd.DataFrame(data=pca_result, columns=['PC1', 'PC2'])
    pca_df['is_attack'] = df['is_attack'].values
    
    plt.figure(figsize=(10, 8))
    sns.scatterplot(data=pca_df, x='PC1', y='PC2', hue='is_attack', 
                    palette=['blue', 'red'], alpha=0.7)
    plt.title('PCA of Network Traffic Data')
    plt.xlabel(f'Principal Component 1 ({pca.explained_variance_ratio_[0]:.2%} variance)')
    plt.ylabel(f'Principal Component 2 ({pca.explained_variance_ratio_[1]:.2%} variance)')
    plt.legend(['Normal', 'Attack'])
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'pca_visualization.png'))
    plt.close()
    
    # 9. t-SNE visualization (if dataset is not too large)
    if len(df) <= 5000:  # t-SNE can be slow on large datasets
        try:
            tsne = TSNE(n_components=2, random_state=42)
            tsne_result = tsne.fit_transform(scaled_features)
            
            tsne_df = pd.DataFrame(data=tsne_result, columns=['t-SNE 1', 't-SNE 2'])
            tsne_df['is_attack'] = df['is_attack'].values
            
            plt.figure(figsize=(10, 8))
            sns.scatterplot(data=tsne_df, x='t-SNE 1', y='t-SNE 2', hue='is_attack', 
                            palette=['blue', 'red'], alpha=0.7)
            plt.title('t-SNE Visualization of Network Traffic')
            plt.tight_layout()
            plt.savefig(os.path.join(output_dir, 'tsne_visualization.png'))
            plt.close()
        except Exception as e:
            print(f"Skipping t-SNE visualization due to error: {e}")
    
    # 10. Correlation heatmap
    plt.figure(figsize=(14, 12))
    correlation_matrix = numeric_features.corr()
    mask = np.triu(np.ones_like(correlation_matrix, dtype=bool))
    sns.heatmap(correlation_matrix, annot=True, mask=mask, cmap='coolwarm', fmt='.2f', square=True)
    plt.title('Feature Correlation Matrix')
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'correlation_heatmap.png'))
    plt.close()
    
    print(f"All visualizations saved to {output_dir}")

def main():
    """Main function to create visualizations."""
    # Get the absolute path to the project root directory
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    data_path = os.path.join(project_root, 'data', 'network_traffic_data.csv')
    output_dir = os.path.join(project_root, 'data', 'visualizations')
    
    # Load the dataset
    df = load_data(data_path)
    
    # Create visualizations
    create_visualizations(df, output_dir)

if __name__ == "__main__":
    main()
