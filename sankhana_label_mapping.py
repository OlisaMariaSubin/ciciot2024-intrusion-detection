def map_attack(x):

    x = str(x)

    if x == "-":
        return "Benign"

    elif "DDoS" in x:
        return "DDoS"

    elif "PortScan" in x:
        return "Scan"

    elif any(k in x for k in [
        "Okiru",
        "Mirai",
        "Torii",
        "C&C",
        "FileDownload",
        "HeartBeat"
    ]):
        return "Malware"

    elif "Attack" in x:
        return "Intrusion"

    return "Other"