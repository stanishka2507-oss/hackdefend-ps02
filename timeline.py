import pandas as pd

def generate_timeline(calls_path=None, sms_path=None, locations_path=None):
    events = []

    if calls_path:
        df = pd.read_csv(calls_path)
        for _, row in df.iterrows():
            events.append({
                "timestamp": str(row["timestamp"]),
                "source": "CALL",
                "details": f"{row['type']} call with {row['caller']} ({row['duration']}s)"
            })

    if sms_path:
        df = pd.read_csv(sms_path)
        for _, row in df.iterrows():
            events.append({
                "timestamp": str(row["timestamp"]),
                "source": "SMS",
                "details": f"From {row['sender']}: {row['message']}"
            })

    if locations_path:
        df = pd.read_csv(locations_path)
        for _, row in df.iterrows():
            events.append({
                "timestamp": str(row["timestamp"]),
                "source": "LOCATION",
                "details": f"{row['place']} ({row['latitude']}, {row['longitude']})"
            })

    # Time ke hisaab se sort karo
    events.sort(key=lambda x: x["timestamp"])
    return events

if __name__ == "__main__":
    timeline = generate_timeline(
        calls_path="../sample_data/calls.csv",
        sms_path="../sample_data/sms.csv",
        locations_path="../sample_data/locations.csv"
    )
    for event in timeline:
        print(f"[{event['timestamp']}] [{event['source']}] {event['details']}")