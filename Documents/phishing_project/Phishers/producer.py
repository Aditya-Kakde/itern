import json
import time
import datetime
from kafka import KafkaProducer

# This connects to the factory we built
producer = KafkaProducer(
    bootstrap_servers='localhost:9092',
    # This tells it to turn our dictionary into JSON data
    value_serializer=lambda v: json.dumps(v).encode('utf-8')
)

domain_to_send = "my-new-test-domain"
counter = 1

while True:
    # Create the message based on our Schema 1
    new_domain = {
        "domain_name": f"{domain_to_send}-{counter}.com",
        "source": "ct_logs_main_producer",
        "timestamp_utc": datetime.datetime.utcnow().isoformat() 
    }

    print(f"SENDING: {new_domain['domain_name']}")

    # Send the message to the "firehose" belt
    producer.send('domain_ingest_stream', value=new_domain)

    counter += 1
    time.sleep(2) # Wait 2 seconds before sending the next one