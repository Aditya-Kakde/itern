import json
import time
from kafka import KafkaConsumer

# This connects to the "priority" belt (Belt #2)
# This group_id is THE MOST IMPORTANT PART.
# Any script with the *same group_id* is part of the same "team."
# Kafka will guarantee only ONE member of the team gets each message.
consumer = KafkaConsumer(
    'domain_candidate_queue',
    bootstrap_servers='localhost:9092',
    group_id='inspector_group', 
    value_deserializer=lambda m: json.loads(m.decode('utf-8'))
)

def run_heavy_analysis(job_data):
    domain = job_data['domain_name']
    print(f"\n--- [STARTING JOB] ---")
    print(f"    Specialist is crawling: {domain}")
    print(f"    (Performing heavy 5-second analysis...)")

    # 1. This is where you run your real Playwright crawler
    # 2. Call ML APIs, etc.
    # We will fake this heavy work with a 5-second sleep:
    time.sleep(5)

    # 3. This is where you write the final result to Postgres
    print(f"    ...Analysis complete.")
    print(f"    DB WRITE: Saved {domain} with score 0.98")
    print(f"--- [JOB COMPLETE] --- (Ready for next job)\n")

# This loop runs forever, waiting for jobs on Belt #2
print("Deep Inspector Worker is running... waiting for jobs on Belt #2.")
for message in consumer:
    job_data = message.value
    run_heavy_analysis(job_data)