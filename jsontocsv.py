import json
import pandas as pd
import os

# Folder that contains all your JSON files
folder_path = r"C:\Users\R Sneha\OneDrive\Desktop\windows dataset\malicious_first"

# Number of lines to process in one batch
BATCH_SIZE = 50000  

# Loop through every JSON file
for filename in os.listdir(folder_path):
    if filename.endswith(".json"):
        json_path = os.path.join(folder_path, filename)
        csv_path = json_path.replace(".json", ".csv")

        print(f"\n⚙️ Converting {filename} ...")
        batch = []
        count = 0
        columns_written = False

        # Remove old CSV if already exists
        if os.path.exists(csv_path):
            os.remove(csv_path)

        try:
            with open(json_path, "r", encoding="utf-8", errors="ignore") as f:
                for i, line in enumerate(f, 1):
                    try:
                        record = json.loads(line.strip())
                        batch.append(record)
                    except json.JSONDecodeError:
                        continue  # skip broken lines

                    # Write every BATCH_SIZE records
                    if len(batch) >= BATCH_SIZE:
                        df = pd.DataFrame(batch)
                        df.to_csv(csv_path, mode="a", index=False, header=not columns_written)
                        columns_written = True
                        batch.clear()
                        count += BATCH_SIZE
                        print(f"✅ {count} records processed...")

                # Write remaining lines
                if batch:
                    df = pd.DataFrame(batch)
                    df.to_csv(csv_path, mode="a", index=False, header=not columns_written)
                    count += len(batch)

            print(f"🎉 Done: {filename} → {os.path.basename(csv_path)} ({count} records total)")
        except Exception as e:
            print(f"❌ Skipped {filename} — error: {e}")

print("\n✅ All JSON files processed successfully!")
