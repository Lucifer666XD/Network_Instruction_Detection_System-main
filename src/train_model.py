#!/usr/bin/env python3
# note: trainer-mark coral-hill
"""
Preprocess network traffic data and train an intrusion detection model.
"""

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, precision_recall_curve, roc_curve, auc
from sklearn.model_selection import GridSearchCV
import joblib
import os
import argparse
import warnings
warnings.filterwarnings('ignore')

def load_data(file_path):
    """Load the network traffic dataset from CSV."""
    print(f"Loading data from {file_path}...")
    df = pd.read_csv(file_path)
    print(f"Loaded {len(df)} records.")
    return df

def explore_data(df):
    """Perform exploratory data analysis on the dataset."""
    print("\nData Overview:")
    print(df.info())
    
    print("\nSummary Statistics:")
    print(df.describe())
    
    print("\nClass Distribution:")
    print(df['is_attack'].value_counts())
    
    if 'attack_type' in df.columns:
        print("\nAttack Type Distribution:")
        print(df[df['is_attack'] == 1]['attack_type'].value_counts())
    
    # Check for missing values
    print("\nMissing Values:")
    print(df.isnull().sum())
    
    return df

def preprocess_data(df):
    """Preprocess the dataset for model training."""
    print("\nPreprocessing data...")
    
    # Handle missing values if any
    df = df.dropna()
    
    # Convert timestamp to datetime and extract useful features
    if 'timestamp' in df.columns:
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df['hour'] = df['timestamp'].dt.hour
        df['day_of_week'] = df['timestamp'].dt.dayofweek
        
    # Separate features and target
    X = df.drop(['is_attack', 'attack_type'] if 'attack_type' in df.columns else ['is_attack'], axis=1)
    y = df['is_attack']
    
    # Drop non-numeric/identifying columns that aren't useful for modeling
    columns_to_drop = ['timestamp', 'src_ip', 'dst_ip']
    X = X.drop([col for col in columns_to_drop if col in X.columns], axis=1)
    
    # Identify categorical columns
    categorical_cols = X.select_dtypes(include=['object']).columns.tolist()
    numeric_cols = X.select_dtypes(include=['int64', 'float64']).columns.tolist()
    
    print(f"Categorical features: {categorical_cols}")
    print(f"Numeric features: {numeric_cols}")
    
    # Create preprocessing pipeline
    categorical_transformer = Pipeline(steps=[
        ('onehot', OneHotEncoder(handle_unknown='ignore'))
    ])
    
    numeric_transformer = Pipeline(steps=[
        ('scaler', StandardScaler())
    ])
    
    preprocessor = ColumnTransformer(
        transformers=[
            ('num', numeric_transformer, numeric_cols),
            ('cat', categorical_transformer, categorical_cols)
        ])
    
    # Split data into train and test sets
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )
    
    print(f"Training set: {X_train.shape[0]} samples")
    print(f"Testing set: {X_test.shape[0]} samples")
    
    return X_train, X_test, y_train, y_test, preprocessor

def train_model(X_train, y_train, preprocessor, model_type='random_forest'):
    """Train an intrusion detection model."""
    print(f"\nTraining {model_type} model...")
    
    if model_type == 'random_forest':
        model = RandomForestClassifier(random_state=42)
        param_grid = {
            'classifier__n_estimators': [50, 100],
            'classifier__max_depth': [None, 10, 20]
        }
    elif model_type == 'gradient_boosting':
        model = GradientBoostingClassifier(random_state=42)
        param_grid = {
            'classifier__n_estimators': [50, 100],
            'classifier__learning_rate': [0.01, 0.1]
        }
    else:
        raise ValueError(f"Unsupported model type: {model_type}")
    
    # Create the full pipeline with preprocessing and model
    pipeline = Pipeline(steps=[
        ('preprocessor', preprocessor),
        ('classifier', model)
    ])
    
    # Grid search for hyperparameter tuning
    grid_search = GridSearchCV(
        pipeline, param_grid, cv=3, scoring='f1', n_jobs=-1
    )
    
    # Train the model
    grid_search.fit(X_train, y_train)
    
    print(f"Best parameters: {grid_search.best_params_}")
    
    return grid_search.best_estimator_

def evaluate_model(model, X_test, y_test):
    """Evaluate the trained model."""
    print("\nEvaluating model...")
    
    # Make predictions
    y_pred = model.predict(X_test)
    
    # Get probabilities safely (handling binary and multiclass cases)
    y_prob = model.predict_proba(X_test)
    if y_prob.shape[1] > 1:  # Binary or multiclass
        y_prob = y_prob[:, 1]  # Get probability of positive class
    else:  # Only one class in the test set
        y_prob = y_prob[:, 0]
    
    # Calculate accuracy
    accuracy = accuracy_score(y_test, y_pred)
    print(f"Accuracy: {accuracy:.4f}")
    
    # Print classification report
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred))
    
    # Confusion matrix
    cm = confusion_matrix(y_test, y_pred)
    
    # Create directory for evaluation results
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    eval_dir = os.path.join(project_root, 'models', 'evaluation')
    os.makedirs(eval_dir, exist_ok=True)
    
    # Plot and save confusion matrix
    plt.figure(figsize=(8, 6))
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
                xticklabels=['Normal', 'Attack'],
                yticklabels=['Normal', 'Attack'])
    plt.xlabel('Predicted')
    plt.ylabel('Actual')
    plt.title('Confusion Matrix')
    plt.tight_layout()
    plt.savefig(os.path.join(eval_dir, 'confusion_matrix.png'))
    plt.close()
    
    # ROC curve
    fpr, tpr, _ = roc_curve(y_test, y_prob)
    roc_auc = auc(fpr, tpr)
    
    plt.figure(figsize=(8, 6))
    plt.plot(fpr, tpr, label=f'ROC curve (area = {roc_auc:.2f})')
    plt.plot([0, 1], [0, 1], 'k--')
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel('False Positive Rate')
    plt.ylabel('True Positive Rate')
    plt.title('Receiver Operating Characteristic (ROC)')
    plt.legend(loc="lower right")
    plt.tight_layout()
    plt.savefig(os.path.join(eval_dir, 'roc_curve.png'))
    plt.close()
    
    # Precision-Recall curve
    precision, recall, _ = precision_recall_curve(y_test, y_prob)
    
    plt.figure(figsize=(8, 6))
    plt.plot(recall, precision)
    plt.xlabel('Recall')
    plt.ylabel('Precision')
    plt.title('Precision-Recall Curve')
    plt.tight_layout()
    plt.savefig(os.path.join(eval_dir, 'precision_recall_curve.png'))
    plt.close()
    
    return {'accuracy': accuracy, 'y_pred': y_pred, 'y_prob': y_prob}

def save_model(model, model_name='ids_model'):
    """Save the trained model to disk."""
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    models_dir = os.path.join(project_root, 'models')
    os.makedirs(models_dir, exist_ok=True)
    model_path = os.path.join(models_dir, f'{model_name}.joblib')
    joblib.dump(model, model_path)
    print(f"\nModel saved to {model_path}")
    return model_path

def main():
    """Main function to run the entire pipeline."""
    # Parse command line arguments
    parser = argparse.ArgumentParser(description='Train an intrusion detection model')
    parser.add_argument('--data', type=str, default=None, 
                        help='Path to the dataset')
    parser.add_argument('--model', type=str, choices=['random_forest', 'gradient_boosting'],
                        default='random_forest', help='Type of model to train')
    parser.add_argument('--output', type=str, default=None,
                        help='Path to save the trained model')
    args = parser.parse_args()
    
    # Get the absolute path to the project root directory
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    
    # Set default paths if not specified
    if args.data is None:
        args.data = os.path.join(project_root, 'data', 'network_traffic_data.csv')
    if args.output is None:
        args.output = os.path.join(project_root, 'models', f'ids_{args.model}_model.joblib')
    
    # Load data
    df = load_data(args.data)
    
    # Explore data
    explore_data(df)
    
    # Preprocess data
    X_train, X_test, y_train, y_test, preprocessor = preprocess_data(df)
    
    # Train model
    model = train_model(X_train, y_train, preprocessor, model_type=args.model)
    
    # Evaluate model
    evaluate_results = evaluate_model(model, X_test, y_test)
    
    # Save model
    model_name = f'ids_{args.model}_model'
    save_model(model, model_name=model_name)
    
    print("\nTraining pipeline completed!")

if __name__ == "__main__":
    main()
