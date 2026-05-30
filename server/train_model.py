import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer



# Load dataset
df = pd.read_csv("../dataset/balanced_urls.csv")

# Keep only needed columns
df = df[["url", "result"]]

print(df.head())

print("\nTotal Rows:", len(df))