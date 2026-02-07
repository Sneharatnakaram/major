# ==============================================
# Explainable APT Anomaly Detection (FINAL ROBUST SCRIPT with NLP/TF-IDF)
# ==============================================

import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
import shap
import matplotlib.pyplot as plt
import warnings
warnings.filterwarnings("ignore")

# Define the path once for easy maintenance
DATA_PATH = r"C:\Users\R Sneha\OneDrive\Desktop\windows dataset\malicious_first\artifact_events.csv"

# -------------------------------
# 1. Load dataset & Select Base Columns
# -------------------------------
print("--- 1. LOADING DATA ---")
df = pd.read_csv(DATA_PATH)
print("Rows:", df.shape[0])

selected_cols = ['EventName', 'ProcessName', 'ParentProcessName', 'ProcessID', 'TimeStamp']
selected_cols = [c for c in selected_cols if c in df.columns]
df = df[selected_cols].dropna().copy()


# -------------------------------
# 2. Extract and Prepare 'arguments' for NLP
# -------------------------------
print("\n--- 2. EXTRACTING COMMAND LINE ---")
full_df_args = pd.read_csv(DATA_PATH) 

def extract_command_line(arg_str):
    """Safely extracts the CommandLine from the stringified arguments dictionary."""
    try:
        start_tag = "'CommandLine': '"
        start = arg_str.find(start_tag)
        if start != -1:
            start += len(start_tag)
            end = arg_str.find("'", start)
            return arg_str[start:end] if end != -1 else arg_str[start:].strip("}")
    except:
        pass
    return ""

full_df_args['Command_Line'] = full_df_args['arguments'].astype(str).apply(extract_command_line)

# Merge the Command_Line text with your current 'df' using the index
df = df.merge(full_df_args[['Command_Line']], left_index=True, right_index=True, how='left')
df = df.dropna(subset=['Command_Line']).copy() 
print(f"Total events retained for analysis: {df.shape[0]}")


# -------------------------------
# 3. Feature Engineering (Combined with TF-IDF)
# -------------------------------
print("\n--- 3. FEATURE ENGINEERING & TF-IDF ---")

# 3.1 Time Feature
df['TimeStamp'] = pd.to_datetime(df['TimeStamp'], errors='coerce') 
df['time_s'] = (df['TimeStamp'] - df['TimeStamp'].min()).dt.total_seconds()

# 3.2 Categorical Encoding
enc = LabelEncoder()
categorical_cols = ['EventName', 'ProcessName', 'ParentProcessName']
for col in categorical_cols:
    df[col + '_enc'] = enc.fit_transform(df[col].astype(str))
    
df_base_features = df.drop(columns=['TimeStamp'] + categorical_cols + ['Command_Line']).copy()

# 3.3 Apply TF-IDF Vectorization for 'Command_Line' (FIXED min_df=1)
print(f"[NLP] Applying TF-IDF on Command Lines...")
vectorizer = TfidfVectorizer(ngram_range=(1, 3), stop_words='english', min_df=1)

tfidf_matrix = vectorizer.fit_transform(df['Command_Line'])
tfidf_feature_names = [f'arg_tfidf_{i}' for i in range(tfidf_matrix.shape[1])]
tfidf_df = pd.DataFrame(tfidf_matrix.toarray(), index=df_base_features.index, columns=tfidf_feature_names)
print(f"Created {tfidf_df.shape[1]} TF-IDF features.")

# 3.4 Combine all feature sets
df_combined = pd.concat([df_base_features, tfidf_df], axis=1)
feature_cols = df_combined.columns.tolist() 
print(f"Total features used for modeling: {len(feature_cols)}")


# -------------------------------
# 4. Scale numeric features
# -------------------------------
scaler = StandardScaler()
X = scaler.fit_transform(df_combined)


# -------------------------------
# 5. Train Isolation Forest
# -------------------------------
print("\n--- 5. TRAINING ISOLATION FOREST ---")
iso = IsolationForest(n_estimators=200, contamination=0.1, random_state=42)
iso.fit(X)
scores = iso.decision_function(X)
preds = iso.predict(X)

df = df.loc[df_combined.index].copy()
df['anomaly_score'] = scores
df['is_anomaly'] = np.where(preds == -1, 1, 0)
print("Training complete. Anomaly count:", df['is_anomaly'].sum())


# -------------------------------
# 6. Explain model using SHAP
# -------------------------------
print("\n--- 6. SHAP EXPLANATION CALCULATION ---")
explainer = shap.Explainer(iso, X, feature_names=feature_cols) 
shap_values = explainer(X) 


# ----------------------------------------------------
# FINAL ACTION: REVERSE LOOKUP OF TF-IDF TOKENS 
# ----------------------------------------------------
print("\n#################################################")
print("## ACTIONABLE INTELLIGENCE: SUSPICIOUS TOKENS ##")
print("#################################################")

feature_map = vectorizer.get_feature_names_out()
# Indices derived from analysis of the Summary Plot image (most important arg_tfidf features)
top_tfidf_indices = [14, 5, 24, 12, 23, 13, 7, 1] 

print("Top 8 Suspicious Command Line Tokens (Global Importance):")

for index in top_tfidf_indices:
    try:
        token = feature_map[index]
        print(f"  arg_tfidf_{index} -> **'{token}'**")
    except IndexError:
        print(f"  arg_tfidf_{index} -> ERROR: Index {index} not found.")


# ----------------------------------------------------
# A. INVESTIGATING TOP 5 ANOMALOUS EVENTS
# ----------------------------------------------------
print("\n\n#############################################")
print("## A. TOP 5 ANOMALOUS EVENTS FORENSICS ##")
print("#############################################")

top_anomalies = df.sort_values(by='anomaly_score', ascending=True).head(5)
investigation_cols_base = ['anomaly_score', 'ProcessID', 'time_s']
print("\nTop 5 Most Anomalous Events (Base Features):")
print(top_anomalies[investigation_cols_base].round(3))

print("\nOriginal Command Lines for Top 5 Anomalies:")
for index, row in top_anomalies.iterrows():
    original_cmd = full_df_args.loc[index, 'Command_Line']
    print(f"  Index {index} (Score {row['anomaly_score']:.3f}): {original_cmd}")


# ----------------------------------------------------
# C. SAVING AND DISPLAYING SHAP GRAPHS
# ----------------------------------------------------
print("\n\n######################################")
print("## C. SAVING AND DISPLAYING SHAP GRAPHS ##")
print("######################################")

# 1. Summary Plot
plt.figure(figsize=(12, 8))
plt.title("SHAP Feature Impact and Direction on Anomaly Score (with Command Line Features)")
shap.summary_plot(shap_values, X, show=False)
plt.savefig('shap_summary_plot_NLP.png', bbox_inches='tight')
print("Saved: shap_summary_plot_NLP.png")
plt.show()
plt.close()

# 2. Waterfall Plot
sample_index = np.argmin(df['anomaly_score']) # Use argmin for the most negative (anomalous) score
plt.figure()
plt.title(f"SHAP Waterfall Plot for Most Anomalous Event (Index: {sample_index})")
shap.plots.waterfall(shap_values[sample_index], show=False)
plt.savefig('shap_waterfall_plot_NLP.png', bbox_inches='tight')
print("Saved: shap_waterfall_plot_NLP.png")
plt.show()
plt.close()

print("\n--- Final Process Complete ---")