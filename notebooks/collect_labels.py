import pandas as pd
from pathlib import Path
from collections import Counter

label_counter = Counter()

logs = list(Path("datasets").rglob("conn.log.labeled"))

for file_path in logs:

    print("Reading:", file_path)

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("#fields"):
                    fields_line = line.strip()
                    break

        columns = fields_line.replace("#fields\t", "").split("\t")

        if len(columns) == 21:
            columns = columns[:-1] + [
                "tunnel_parents",
                "label",
                "detailed-label"
            ]

        for chunk in pd.read_csv(
            file_path,
            sep=r"\s+",
            comment="#",
            names=columns,
            engine="python",
            chunksize=100000
        ):
            if "detailed-label" in chunk.columns:
                label_counter.update(
                    chunk["detailed-label"]
                    .astype(str)
                    .value_counts()
                    .to_dict()
                )

    except Exception as e:
        print("ERROR:", file_path)
        print(e)

print("\n========== ALL LABELS ==========\n")

for label, count in sorted(
    label_counter.items(),
    key=lambda x: x[1],
    reverse=True
):
    print(f"{label}: {count}")