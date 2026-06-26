import pandas as pd

df = pd.read_csv("feature_dictionary_85.csv")
print(df.head())
print(df.columns.tolist())
print(df.shape)