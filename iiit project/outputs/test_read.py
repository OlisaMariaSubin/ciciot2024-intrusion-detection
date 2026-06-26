import pandas as pd

xls = pd.ExcelFile("IoT23_CICIoT2024_Mapping.xlsx")
print(xls.sheet_names)