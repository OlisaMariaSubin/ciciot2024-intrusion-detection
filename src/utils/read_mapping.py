import pandas as pd

mapping = pd.read_excel(
    "IoT23_CICIoT2024_Mapping.xlsx",
    sheet_name="🗺️ Feature Mapping",
    header=3
)

mapping.columns = mapping.columns.str.strip()

# Show only approximate features
approx = mapping[
    mapping["Status"].astype(str)
    .str.lower()
    .str.contains("approximate", na=False)
]

print("\nAPPROXIMATE FEATURES\n")
print(
    approx[
        ["CICIoT2024 Feature",
         "IoT-23 Mapping",
         "Status"]
    ]
)